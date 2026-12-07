"""The class generators I01 to I20 of the specification vectors.  Standard library only.

Every expected value is computed by an idref module written from docs/spec (enc, model, address,
bech32m, merkle, tags, vecref), and where two idref modules cover the same function (enc and
model both encode transactions, both compute fees, both read headers) the generator asserts that
they agree before it writes the record.  A disagreement stops the run: it is a defect of the
specification or of a reading of it, and is fixed there.

Real signatures only: keys and signatures come from the fixture (see vecworld).  The cases that
need a tampered, missing or crafted input are not generated; SECURITY_TEST_LIST lists them.
"""

from __future__ import annotations

import json
import os
from typing import Dict, List, Optional, Tuple

from . import address as A
from . import banned as BANNED
from . import bech32m as B
from . import config as CF
from . import enc as E
from . import merkle as MK
from . import model as M
from . import tags as T
from . import vecref as R
from .model import Config, Entry, Refusal, SigContext, Tx, ROOT, ZERO32, address_of, key_id
from .vecworld import ONE, World, sha, vector_seed
from .vectors import (
    G_API, G_GEN1, G_GEN2, G_MEASURE, G_RULES, G_VEC, G_WIRE, Ctx, op,
)

H = lambda b: bytes(b).hex()  # noqa: E731
SUP = M.SUPPLY

SECURITY_TEST_LIST = [
    "bad_signature (stage 2): an account, second-key or multisig-member signature that does not verify",
    "bad_proof (stage 5): a proof of possession that does not verify, for SECOND_KEY_REGISTER, "
    "VALIDATOR_REGISTER (both slots), KEY_ROTATE and VALIDATOR_UPDATE; and a proof made for another role",
    "bad_authorization: a NAME_CLAIM whose holder authorization has a wrong, missing or surplus signature",
    "bad_block_signature: a block witness that does not verify under the producer's consensus key; the old "
    "key after a pending key is enacted",
    "zero witness count outside genesis (witness_count_zero) and a missing required member (witness_members), "
    "key_not_allowed, key_address_mismatch, truncated and trailing_bytes cases of a witness (they leave a "
    "transaction without, or with a cut, signature)",
    "bad_scheme and bad_signature_length of a witness entry or of a block witness; a witness entry whose scheme "
    "byte is not ML-DSA-65; a signed block witness at height 1 (bad_block_witness)",
    "a key whose t1 is all zero in SECOND_KEY_REGISTER, KEY_ROTATE or VALIDATOR_UPDATE (a proof of possession "
    "by a key without a secret); a signature made by a key other than the one in its witness entry; a signature "
    "made for another transaction",
    "genesis: a signature or proof made under another ceremony id; a registration with an invalid signature",
    "I11 refusals that need a wrong signature, a cut or over-long object, a wrong count or a wrong layout byte; "
    "hello, frame and TLS refusals (bad_hello, bad_frame, tls_profile_violation, chain_id_mismatch and the "
    "other hello mismatches)",
    "I13 cross-role proofs (a proof of possession for another role) and the zero-count witness",
]

# =====================================================================================================
# the operation table
# =====================================================================================================

# I01 addresses and Bech32m text
op("I01", "bech32m_decode", "heartwood-primitives::bech32m", G_VEC,
   "input {text}; output {hrp, data} (5-bit symbols, checksum removed) or {refusal}. BIP-350 valid and invalid strings.")
op("I01", "address_from_key", "heartwood-primitives::address", G_VEC,
   "input {seed, public_key}; output {address, key_id, node_id, text_mainnet, text_other}.")
op("I01", "address_text_encode", "heartwood-primitives::address", G_VEC,
   "input {address, prefix}; output {text}.")
op("I01", "address_text_parse", "heartwood-primitives::address", G_VEC,
   "input {text, network_prefix}; output {address} or {refusal}.")

# I02 transaction encoding and ids
op("I02", "tx_encode", "heartwood-crypto::transactions::codec", G_VEC,
   "input {fields of the transaction, witness entries with signatures}; output {u, w, t, txid, length, signatures}.")
op("I02", "tx_decode", "heartwood-crypto::transactions::codec", G_VEC,
   "input {t}; output {fields} that re-encode to t, or {refusal}.")
op("I02", "tx_id", "heartwood-crypto::transactions::codec", G_VEC,
   "input {u}; output {txid}.")

# I03 witnesses and signing messages
op("I03", "signing_message", "heartwood-primitives::signing", G_VEC,
   "input {tag, chain_id, context, digest}; output {message}.")
op("I03", "tx_signing_message", "heartwood-primitives::signing", G_VEC,
   "input {t, chain_id, context}; output {txid, message} (context: the genesis hash, or the ceremony id inside block 1).")
op("I03", "pop_signing_message", "heartwood-primitives::signing", G_VEC,
   "input {role, account, nonce, public_key, chain_id, context}; output {digest, message}.")
op("I03", "name_transfer_signing_message", "heartwood-primitives::signing", G_VEC,
   "input {name, holder, recipient, holder_nonce, expiry, chain_id, context}; output {digest, message}.")
op("I03", "message_signing_message", "heartwood-primitives::signing", G_VEC,
   "input {text, chain_id, context}; output {digest, message}; the digest is plain SHA-256 of the text.")
op("I03", "witness_encode", "heartwood-crypto::transactions::codec", G_VEC,
   "input {entries: [{member, public_key, signature}]}; output {witness, length}.")
op("I03", "signature_verify", "heartwood-primitives::mldsa", G_VEC,
   "input {public_key, message, signature}; output {valid: true}. Valid signatures only: the fixture holds no other.")

# I04 headers, block ids, roots and version refusals
op("I04", "header_encode", "heartwood-crypto::blocks::serialiser", G_VEC,
   "input {fields}; output {header, block_id, length}.")
op("I04", "header_decode", "heartwood-crypto::blocks::deserialiser", G_VEC,
   "input {header, listed_versions}; output {fields, block_id} or {refusal}.")
op("I04", "block_decode", "heartwood-crypto::blocks::deserialiser", G_VEC,
   "input {block}; output {header fields, block_id, transactions: [txid], witness_length} or {refusal}.")
op("I04", "block_roots", "heartwood-crypto::blocks::block", G_VEC,
   "input {transactions: [t]}; output {payload_root, witness_root, payload_length}.")

# I05 economic-results hashes
op("I05", "economics_hash", "heartwood-crypto::blocks::economics", G_VEC,
   "input {burned_fees, donations: [{address, amount}] in any order, producer, forger_payout}; output {hash}.")
op("I05", "block_economics", "heartwood-forger / heartwood-state (block production)", G_GEN1,
   "input {reward, fees: [fee], donation_bp: [{address, bp}], producer}; output {total_fee, burned_fees, donations, forger_payout, hash}.")
op("I05", "reward_tier", "heartwood-forger / heartwood-state (block production)", G_GEN1,
   "input {rank, produced_before}; output {reward}.")

# I06 Merkle roots and proofs
op("I06", "merkle_root", "heartwood-crypto::blocks::merkle", G_VEC,
   "input {items}; output {root}.")
op("I06", "merkle_proof", "heartwood-crypto::blocks::merkle", G_VEC,
   "input {items, index}; output {root, proof: [[side, hash]]}.")
op("I06", "merkle_verify", "heartwood-crypto::blocks::merkle", G_VEC,
   "input {item, proof, root}; output {valid}. Wrong item or index gives false.")

# I07 name rules
op("I07", "name_syntax", "heartwood-primitives::name", G_VEC,
   "input {name}; output {accepted} or {refusal}. 1 to 20 bytes, each a to z.")
op("I07", "block_apply", "heartwood-state (rules) / heartwood-crypto::validation::names", G_RULES,
   "input {chain, after_height, block}; output {accepted, block_id, csd2_height_digest} or {refusal}. The state is "
   "the chain's after `after_height` blocks (chains/<chain>.json, genesis/<chain>.json).")

# I08 vote rules
op("I08", "vote_split", "heartwood-state (votes)", G_RULES,
   "input {balance, basis_points}; output {shares}: floor shares, the leftover units one each to the first entries.")
op("I08", "block_apply", "heartwood-state (rules)", G_RULES,
   "as I07 block_apply, for VOTE transactions.")
op("I08", "vote_weights", "heartwood-state (votes)", G_RULES,
   "input {chain, after_height}; output {threshold, weights: [{validator, weight}], ranking: [validator]}: the snapshot "
   "taken from the state after that block.")

# I09 fee floors
op("I09", "fee_floor", "heartwood-crypto::fees", G_VEC,
   "input {length, signatures, addon_bytes, min_fee, allowance}; output {units, fee} or {refusal}.")

# I10 genesis
op("I10", "ceremony_id", "heartwood-primitives::signing", G_VEC,
   "input {chain_id, network_name, epoch, nonce}; output {preimage, ceremony_id} or {refusal}. The inputs are the ones "
   "the function's types take (a `u32` epoch, a 32-byte nonce). An epoch outside 32 bits is judged by `network_load` "
   "(I16, the `network.json` reader) and a nonce that is not 32 bytes by `genesis_nonce_parse`; the two kinds of input "
   "that `signing::ceremony_id` cannot take are not records of this operation.")
op("I10", "genesis_nonce_parse", "heartwood-cli (genesis ceremony --ceremony-nonce)", G_VEC,
   "input {nonce: text}; output {nonce} or {refusal: bad_input}: the ceremony nonce as `genesis ceremony` reads it "
   "from its hidden `--ceremony-nonce` flag, 64 hexadecimal digits. `genesis.md` names `bad_input` for a flag the "
   "command cannot read or that does not describe what it says; it names no code for the length of a nonce alone, "
   "so this reading is provisional. (`network devnet --ceremony-nonce` is a second reader of a nonce; it has no stable "
   "word for a wrong length and is not judged here.)")
op("I10", "genesis_build", "heartwood-crypto::genesis (devnet profile)", G_GEN1,
   "input {chain_id, network_name, epoch, nonce, active_validators, transactions: [t]} or {genesis: name}; output "
   "{ceremony_id, block, block_id, header, state: csd2 height digest} or {refusal}. An inline record carries no "
   "milestone configuration; the development profile's milestone values apply (genesis.md, Profiles; reference: "
   "`idref.genesis.devnet_config`, which is the model's defaults with the record's chain id, active_validators and "
   "a revoke delay of twice the validators). The reference builds these inline records with those values and the "
   "version-1 banned name list, which the development profile's milestones put in force at block 1 (genesis.md: "
   "reserved names and the banned-word list still apply at genesis). The subject takes the configuration of the "
   "stored devnet-53 chain, which is that profile at 53 validators with the same list, and sets the record's chain "
   "id, active_validators and a revoke delay of twice the validators. The two configurations are equal; the revoke "
   "delay is read only by resignations and does not reach block 1.")
op("I10", "genesis_refusal", "heartwood-state (genesis rules)", G_RULES,
   "as genesis_build, for inputs the block rules refuse at height 1; output {refusal}.")
op("I10", "genesis_header", "heartwood-crypto::blocks::block", G_VEC,
   "input {ceremony_id, epoch, transactions: [t]}, the whole transaction list of block 1 in block order; output "
   "{header, block_id}: the fixed header fields of block 1 (count, payload length and roots cover the whole list; "
   "encoded timestamp 0 under any absolute epoch). A record is self-contained: no other record is needed to judge it.")

# I11 attestations
op("I11", "attestation_message", "heartwood-p2p-wire (attestation v2)", G_WIRE,
   "input {validator, round, version, chain_id, context}; output {body, digest, message} or {refusal: bad_attestation}.")
op("I11", "attestation_object", "heartwood-p2p-wire (attestation v2)", G_WIRE,
   "input {validator, round, version, chain_id, context, signer, public_key, signature}; output {object, length, "
   "signature_valid: true}. The record carries the genuine signature (made by `tools/sign-fixtures` over the signing "
   "message, from the key named by `signer`); the harness holds no secret key and reads no fixture file. The subject "
   "builds the signing message with the production code, writes the object from the body and the signature, reads it "
   "back, and verifies the signature with the record's public key: a signature over another message would verify "
   "false.")
op("I11", "attestation_accept", "heartwood-p2p-wire (attestation v2)", G_WIRE,
   "input {chain, after_height, node_round, object}; output {outcome: counted} or {outcome: ignored, reason}: "
   "ignored is silence, and the reason is the variant of the node's store: `outside_window` (the node's round is "
   "neither the attestation's round nor the next), `no_key` (the name is no registered validator) or `bad_signature` "
   "(a genuine signature by a key that is not the validator's consensus key). `wire.md` states these conditions in "
   "prose and names no label, so the labels are the store's (snake case); it fixes no order of the checks, so a "
   "record breaks one rule only. The store's fourth reason, `key_replaced`, has no record: the node's chain view "
   "answers `no_key` for the previous round of a key replaced at the start of the current one, so the store never "
   "reaches that variant from the node's own view (a finding for the specification and the store, not a record).")

# I12 CSD-2
op("I12", "chain_replay", "heartwood-state / heartwood-blockchain (CSD-2)", G_RULES,
   "input {chain, heights}; output {steps: [{height, block_id, csd2_height_digest, csd2_chain_digest, supply}]}: "
   "genesis/<chain>.json and chains/<chain>.json applied block by block.")
op("I12", "csd2_sections", "heartwood-state (CSD-2)", G_RULES,
   "input {chain, height}; output {sections: [{name, payload_length, hash}], height_digest}.")
op("I12", "forging_order", "heartwood-state (rounds)", G_RULES,
   "input {seats, round}; output {order, rejected_draws}: indices into the rank order, in forging order, and the number of "
   "words of the hash stream thrown away by the unbiased draw.")

# I13 static refusals of encodings
op("I13", "tx_static_refusal", "heartwood-crypto::transactions::codec", G_VEC,
   "input {t}; output {refusal}: the first refusal of decoding and the static checks of the body, "
   "for a transaction whose signatures are valid for the bytes it has.")

op("I13", "block_apply", "heartwood-state (rules)", G_RULES,
   "as I07 block_apply, for refusals reached by judging a block of valid encodings against a state.")

# I15 JSON forms of transactions
op("I15", "tx_to_json", "heartwood-crypto::transactions::json", G_VEC,
   "input {t, network_prefix}; output {json}: the submit form of api.md section 6.1.")
op("I15", "tx_from_json", "heartwood-crypto::transactions::json", G_VEC,
   "input {json, network_prefix}; output {t, txid} or {refusal}, by the order of reading of api.md section 6.1.")

# I16 configuration schema refusals
op("I16", "donations_load", "heartwood-cli (milestones loader)", G_VEC,
   "input {donations: [{address, basis_points}]}; output {accepted} or {refusal}.")
op("I16", "milestones_load", "heartwood-cli (milestones loader)", G_VEC,
   "input {milestones: [entry]}, the entries as the file writes them; output {accepted} or {refusal}.")
op("I16", "network_load", "heartwood-crypto::managers (network.json reader)", G_VEC,
   "input {network: object}, the keys of `network.json`; output {accepted, epoch_seconds} or {refusal}, by the order "
   "of refusals of `config.md`.")
op("I16", "version_listed", "heartwood-crypto::blocks::deserialiser", G_VEC,
   "input {kind, version, listed}; output {accepted} or {refusal}.")

# I17 name-transfer authorizations
op("I17", "block_apply", "heartwood-state (rules)", G_RULES,
   "as I07 block_apply, for NAME_CLAIM transactions.")

# I18 SHARE_DECLARE
op("I18", "block_apply", "heartwood-state (rules)", G_RULES,
   "as I07 block_apply, for SHARE_DECLARE transactions.")

# I19 memos and measurement: the indexer's own test judges these three, not the difftest subject table
MEASURE_TEST = "packages/indexer/tests/measure_vectors.rs"
RECEIVED_TEST = "packages/indexer/tests/received_vectors.rs"
op("I19", "declaration_memo", "indexer (declarations)", G_MEASURE,
   "input {memo}; output {verdict: parsed or unparsed, fields, complete}.", judged_in=MEASURE_TEST)
op("I19", "reliability", "indexer (reliability)", G_MEASURE,
   "input {as_of_seconds, window_days, seated, produced, missed}; output {produced, missed, seated_seconds, ppm, reason}.",
   judged_in=MEASURE_TEST)

op("I19", "terms_effective", "indexer (reward-sharing terms)", G_MEASURE,
   "input {declared_seconds, interval_days}; output {effective_seconds}.", judged_in=MEASURE_TEST)

# I20 received table: judged by the indexer's own test as well
op("I20", "received_rows", "indexer (received table)", G_API,
   "input {height, timestamp, transactions, donations, producer, forger_payout}; output {rows}.",
   judged_in=RECEIVED_TEST)

# I14 ROOT's AssetId and amount text
op("I14", "amount_text_parse", "heartwood-primitives::amount", G_VEC,
   "input {text}; output {amount} (decimal) or {refusal}.")
op("I14", "amount_text_format", "heartwood-primitives::amount", G_VEC,
   "input {amount}; output {text, le16}.")
op("I14", "asset_id_parse", "heartwood-primitives::asset", G_VEC,
   "input {text}; output {asset_id, is_root} or {refusal}.")
op("I14", "root_constants", "heartwood-primitives::asset", G_VEC,
   "input {}; output {asset_id, decimals, one_root, supply}.")


# =====================================================================================================
# helpers
# =====================================================================================================


def stream_bytes(label: str, n: int) -> bytes:
    return M.stream(b"heartwood vector bytes/" + label.encode("ascii"), n)


def refusal(code: str, detail: str = "") -> dict:
    return {"refusal": code}


def run_refusal(fn):
    """(True, value) or (False, code)."""
    try:
        return True, fn()
    except (Refusal, E.Refusal, A.AddressError, B.Bech32Error) as e:
        return False, e.code
    except ValueError as e:  # the model's own range errors
        return False, "bad_length"


# =====================================================================================================
# I01
# =====================================================================================================

BIP350_VALID = [
    "A1LQFN3A", "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]
BIP350_INVALID = [
    "\x201xj0phk", "\x7f1g6xzxy", "\x801vctc34",
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m", "1qyrz8wqd2c9m", "y1b0jsk6g", "lt1igcx5c0", "in1muywd", "mm1crxm3i", "au1s5cgom",
    "M1VUXWEZ", "16plkw9", "1p2gdwpf",
]

KEY_NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"]


def gen_I01(ctx: Ctx) -> None:
    sg = ctx.signer
    for s in BIP350_VALID + BIP350_INVALID:
        ok, v = run_refusal(lambda s=s: B.decode(s))
        out = {"hrp": v[0], "data": v[1]} if ok else {"refusal": v}
        ctx.add("I01", "bech32m_decode", {"text": s}, out,
                "BIP-350 " + ("valid" if s in BIP350_VALID else "invalid"))
    # the all-symbol and short strings of our own
    for hrp, data in [("ice", []), ("tice", [0] * 52), ("a", [31] * 10), ("x", list(range(32)))]:
        txt = B.encode(hrp, data)
        ctx.add("I01", "bech32m_decode", {"text": txt}, {"hrp": hrp, "data": data}, "encoded by the reference")
    addrs = []
    for i, name in enumerate(KEY_NAMES):
        label = "vec/" + name
        key = sg.key(label)
        a = address_of(key)
        addrs.append(a)
        ctx.add("I01", "address_from_key", {"seed": label, "public_key": H(key)},
                {"address": H(a), "key_id": H(key_id(key)), "node_id": H(M.node_id(key)),
                 "text_mainnet": A.address_text(a, "ice"), "text_other": A.address_text(a, "tice")},
                "fixture key " + name)
        assert a == A.address(2, key)
    for i in range(20):
        label = "dev/val/%d/%s" % (i, ("account", "consensus", "node")[i % 3])
        key = sg.key(label)
        a = address_of(key)
        addrs.append(a)
        ctx.add("I01", "address_from_key", {"seed": label, "public_key": H(key)},
                {"address": H(a), "key_id": H(key_id(key)), "node_id": H(M.node_id(key)),
                 "text_mainnet": A.address_text(a, "ice"), "text_other": A.address_text(a, "tice")},
                "development fixture key " + label)
    for name in ["alice", "bob", "carol", "zed", "validator-node", "genesis-account-0"]:
        key = M.example_key(name)
        a = address_of(key)
        addrs.append(a)
        ctx.add("I01", "address_from_key", {"seed": None, "public_key": H(key)},
                {"address": H(a), "key_id": H(key_id(key)), "node_id": H(M.node_id(key)),
                 "text_mainnet": A.address_text(a, "ice"), "text_other": A.address_text(a, "tice")},
                "example key " + name + " (no secret key)")
    specials = [ZERO32, bytes(range(32)), bytes([0xFF]) * 32, bytes([0x10]) * 32, bytes([i * 8 for i in range(32)])]
    for a in specials + addrs[:6]:
        for pre in ("ice", "tice"):
            t = A.address_text(a, pre)
            ctx.add("I01", "address_text_encode", {"address": H(a), "prefix": pre}, {"text": t}, "encode")
            ctx.add("I01", "address_text_parse", {"text": t, "network_prefix": pre}, {"address": H(a)}, "round trip")
    # parse refusals
    base = addrs[0]
    good = A.address_text(base, "tice")
    gmain = A.address_text(base, "ice")

    def parse(text, prefix, note, expect=None):
        ok, v = run_refusal(lambda: A.parse_address_text(text, prefix))
        out = {"address": H(v)} if ok else {"refusal": v}
        if expect is not None:
            assert (out.get("refusal") or "accepted") == expect, (note, out)
        ctx.add("I01", "address_text_parse", {"text": text, "network_prefix": prefix}, out, note)

    parse(good.upper(), "tice", "all upper case is accepted", "accepted")
    parse(good[:4] + good[4:].upper(), "tice", "mixed case", "mixed_case")
    parse(good[:-1] + ("q" if good[-1] != "q" else "p"), "tice", "last checksum symbol changed", "bad_checksum")
    parse(good[:10] + ("q" if good[10] != "q" else "p") + good[11:], "tice", "a data symbol changed", "bad_checksum")
    parse(gmain, "tice", "mainnet text on another network", "wrong_network")
    parse(good, "ice", "other network text on mainnet", "wrong_network")
    parse(A.address_text(base, "tice").replace("tice", "xice", 1), "tice", "prefix changed without the checksum", "bad_checksum")
    for pfx in ("bc", "ice2", "t"):
        txt = B.encode(pfx, B.convertbits(list(base), 8, 5, True))
        parse(txt, "tice", "unknown prefix with a valid checksum", "bad_format")
    parse(good[4:], "tice", "no prefix and separator", "bad_format")
    parse("", "tice", "empty", "bad_format")
    parse("tice1", "tice", "no data", "bad_format")
    parse("tice1qqqqq", "tice", "five data characters", "bad_format")
    parse(good + "q" * 40, "tice", "longer than 90 characters", "bad_format")
    parse(good[:20] + "b" + good[21:], "tice", "a character outside the alphabet", "bad_format")
    parse("tice" + good[4:].replace("1", "\x7f", 1), "tice", "a character outside 33 to 126", "bad_format")
    # 31 bytes and 33 bytes
    for n in (31, 33, 20, 21):
        data = B.convertbits(list(bytes(range(n))), 8, 5, True)
        parse(B.encode("tice", data), "tice", "%d address bytes" % n, "bad_length")
    # padding bits set with a valid checksum
    data = B.convertbits(list(base), 8, 5, True)
    data[-1] |= 1
    parse(B.encode("tice", data), "tice", "padding bits set", "bad_padding")
    data[-1] |= 8
    parse(B.encode("tice", data), "tice", "padding bits set (top bit)", "bad_padding")
    # a Base58-looking string and a hex string
    parse("TQmu1kUHMd2qjUj8R2dcDj5Z6bC8j8Y3r1", "tice", "a Base58 string (mixed case)", "mixed_case")
    parse("tqmu1kuhmd2qjuj8r2dcdj5z6bc8j8y3r1", "tice", "a Base58 string folded to lower case", "bad_format")
    parse(H(base), "tice", "the address in hexadecimal", "bad_format")
    # more single-symbol flips on five addresses
    for a in addrs[1:6]:
        t = A.address_text(a, "tice")
        pos = 7 + (a[0] % 40)
        alt = "q" if t[pos] != "q" else "p"
        parse(t[:pos] + alt + t[pos + 1:], "tice", "one symbol changed", "bad_checksum")


# =====================================================================================================
# I14
# =====================================================================================================

AMOUNT_TEXTS = [
    "0", "1", "9", "10", "1000000000000000000", "340282366920938463463374607431768211455",
    "340282366920938463463374607431768211456", "01", "-1", "1e3", "+1", "", " 1", "1 ", "1.0", ".5", "0x10",
    "00", "000", "9" * 39, "9" * 40, "9" * 5000, "0" + "9" * 4999, "１２", "1_000", "1,000", "٣", "10" * 19,
    "100000000000000000000000000", "99999999999999999999999999999999999999",
    "340282366920938463463374607431768211454", "34028236692093846346337460743176821145",
    "340282366920938463463374607431768211455 ", "0.0", "1\n", "\t1", "1f", "NaN", "Infinity",
]


def gen_I14(ctx: Ctx) -> None:
    for s in AMOUNT_TEXTS:
        ok, v = run_refusal(lambda s=s: E.parse_amount_text(s))
        # the model's reading of the same rule
        out = {"amount": str(v)} if ok else {"refusal": v}
        shown = s if len(s) <= 80 else s[:20] + "..."  # long texts are described by the note
        rec_in = {"text": s}
        ctx.add("I14", "amount_text_parse", rec_in, out, "text of %d characters" % len(s))
    for v in [0, 1, 255, 256, 65535, 10**18, 10**26, 2**64 - 1, 2**64, 2**127, 2**128 - 1, 34_000_000 * ONE,
              123456789012345678901234567890, 18 * 10**17, 31250000000000, 2**32, 2**32 - 1]:
        ctx.add("I14", "amount_text_format", {"amount": str(v)}, {"text": E.amount_text(v), "le16": H(M.u128(v))},
                "u128 as decimal text and little-endian bytes")
    for s in ["0" * 64, "00" * 31 + "01", "ab" * 32, "0" * 63, "0" * 65, "0" * 62 + "zz", "0" * 63 + "A",
              "f" * 64, " " + "0" * 63, "0" * 64 + "\n", "", "0x" + "0" * 62, "00" * 32]:
        def parse(s=s):
            if len(s) != 64 and all(c in "0123456789abcdef" for c in s):
                raise E.Refusal("bad_length")
            if any(c not in "0123456789abcdef" for c in s):
                raise E.Refusal("bad_hex")
            return bytes.fromhex(s)
        ok, v = run_refusal(parse)
        out = {"asset_id": H(v), "is_root": v == ROOT} if ok else {"refusal": v}
        ctx.add("I14", "asset_id_parse", {"text": s}, out, "asset id text of %d characters" % len(s))
    ctx.add("I14", "root_constants", {}, {"asset_id": H(ROOT), "decimals": 18, "one_root": str(ONE), "supply": str(SUP),
                                          "supply_root": "100000000"}, "ROOT")


# =====================================================================================================
# I09
# =====================================================================================================


def gen_I09(ctx: Ctx) -> None:
    cfg = Config()
    grid_len = [0, 1, 100, 158, 3000, 3001, 5000, 5268, 5426, 6000, 9946, 10610, 15878, 16576, 32768]
    for length in grid_len:
        for w in (0, 1, 2, 5):
            for addon in (0, 85):
                fee_units = E.fee_units(length, w, addon)
                f = E.fee_floor(length, w, addon, cfg.min_fee)
                assert f == fee_units * cfg.min_fee
                if (length + w * 7 + addon) % 3 == 0 or w == 1 and addon == 0:
                    ctx.add("I09", "fee_floor",
                            {"length": length, "signatures": w, "addon_bytes": addon, "min_fee": str(cfg.min_fee),
                             "allowance": 3000}, {"units": str(fee_units), "fee": str(f)},
                            "len %d, w %d, addon %d" % (length, w, addon))
    for c in ctx.cat:
        if c.height == 1 and c.tx.kind == M.GENESIS_ISSUE:
            continue
        tx = M.decode_t(c.t())
        length = len(c.t())
        w = M.signature_count(tx)
        addon = cfg.addon_bytes.get(tx.kind, 0)
        zero = tx.kind == M.VALIDATOR_RESIGN or (tx.kind == M.BURN)
        f = 0 if zero else E.fee_floor(length, w, addon, cfg.min_fee)
        ctx.add("I09", "fee_floor", {"length": length, "signatures": w, "addon_bytes": addon, "min_fee": str(cfg.min_fee),
                                      "allowance": 3000, "operation": M.TYPE_NAMES[tx.kind]},
                {"units": str(0 if zero else E.fee_units(length, w, addon)), "fee": str(f)},
                "the floor of " + c.name + (" (the floor of this operation is zero)" if zero else ""))
    # the rounding: odd and even reduced sizes
    for length, w in [(3001, 1), (3002, 1), (3003, 1), (6001, 2), (6002, 2), (6003, 2)]:
        u = E.fee_units(length, w, 0)
        ctx.add("I09", "fee_floor", {"length": length, "signatures": w, "addon_bytes": 0, "min_fee": "1", "allowance": 3000},
                {"units": str(u), "fee": str(E.fee_floor(length, w, 0, 1))}, "ceil of the half at the allowance edge")
    # without the allowance (allowance 0), and other minimum fees
    for allowance in (0, 1500):
        for length in (158, 5268, 15878):
            ctx.add("I09", "fee_floor", {"length": length, "signatures": 2, "addon_bytes": 0, "min_fee": "1000",
                                          "allowance": allowance},
                    {"units": str(E.fee_units(length, 2, 0, allowance)),
                     "fee": str(E.fee_floor(length, 2, 0, 1000, allowance))}, "allowance %d" % allowance)
    # overflow
    ok, v = run_refusal(lambda: E.fee_floor(32768, 0, 0, 2**128 - 1))
    ctx.add("I09", "fee_floor", {"length": 32768, "signatures": 0, "addon_bytes": 0, "min_fee": str(2**128 - 1),
                                  "allowance": 3000}, {"refusal": v}, "the product is above u128")
    ok, v = run_refusal(lambda: E.fee_floor(10, 0, 2**127, 2**2))
    ctx.add("I09", "fee_floor", {"length": 10, "signatures": 0, "addon_bytes": 2**127, "min_fee": "4",
                                  "allowance": 3000}, {"refusal": v}, "the product is above u128 (addon)")


# =====================================================================================================
# I05
# =====================================================================================================


def gen_I05(ctx: Ctx) -> None:
    cfg = Config()
    prod = bytes([0x42]) * 32
    cases = [
        (0, [], ZERO32, 0),
        (1800000, [(bytes([0x0E]) * 32, 95 * 10**15), (bytes([0x0D]) * 32, 95 * 10**15)], prod, 1710000000000200002),
        (900000, [(bytes([0x0D]) * 32, 90 * 10**15), (bytes([0x0E]) * 32, 90 * 10**15)], prod, 1620000000000100001),
    ]
    # donations with 0, 1, 2, 3, 5, 10 and 255 entries
    for n in (0, 1, 2, 3, 5, 10, 17, 255):
        ds = [(M.sha256(bytes([i, n])), (i + 1) * 10**15) for i in range(n)]
        cases.append((n * 1000003, ds, M.sha256(bytes([n])), 10**18 + n))
    for burned in (0, 1, 2**64, 2**128 - 1):
        cases.append((burned, [(bytes([1]) * 32, 7)], prod, 5))
    for payout in (0, 2**128 - 1):
        cases.append((3, [], prod, payout))
    for burned, ds, producer, payout in cases:
        h = M.economics_hash(burned, ds, producer, payout)
        h2 = E.tags.th(T.ECONOMICS, M.u128(burned) + bytes([len(ds)]) + b"".join(a + M.u128(m) for a, m in sorted(ds)) + producer + M.u128(payout))
        assert h == h2
        rev = list(reversed(ds)) if len(ds) < 8 else ds[::-1]
        inp = {"burned_fees": str(burned), "donations": [{"address": H(a), "amount": str(m)} for a, m in rev],
               "producer": H(producer), "forger_payout": str(payout)}
        ctx.add("I05", "economics_hash", inp, {"hash": H(h)},
                "%d donation(s) given in descending order; the hash sorts them" % len(ds))
        if len(ds) >= 2:
            # the same donations in ascending order give the same hash
            inp2 = dict(inp)
            inp2["donations"] = [{"address": H(a), "amount": str(m)} for a, m in sorted(ds)]
            ctx.add("I05", "economics_hash", inp2, {"hash": H(h)}, "the same donations in ascending order")
    # block economics from the fees
    bps = [(bytes([0x0D]) * 32, 500), (bytes([0x0E]) * 32, 500)]
    for rank, produced in [(1, 0), (10, 0), (11, 0), (21, 0), (22, 0), (32, 0), (33, 0), (43, 0), (44, 0), (53, 0),
                           (1, 1), (53, 3)]:
        reward = cfg.reward_secondary if produced else cfg.reward_tiers[cfg.tier(rank)]
        ctx.add("I05", "reward_tier", {"rank": rank, "produced_before": produced}, {"reward": str(reward)},
                "tier of rank %d; the secondary reward after a block in the round" % rank)
    for rank in range(1, 54):
        if rank in (1, 10, 11, 21, 22, 32, 33, 43, 44, 53):
            continue
        ctx.add("I05", "reward_tier", {"rank": rank, "produced_before": 0}, {"reward": str(cfg.reward_tiers[cfg.tier(rank)])},
                "tier of rank %d" % rank)
    fee_sets = [[], [0], [1000001], [1000001, 1000001], [2000002], [1, 10, 100], [3, 3, 3, 3], [10**15, 2 * 10**15, 3 * 10**15 + 1],
                [2**64, 2**64 + 1], [10**16 + 7], [9_999, 10_001, 19_999]]
    for fees in fee_sets:
        for reward in (cfg.reward_tiers[0], cfg.reward_secondary, 1_800_000_000_000_000_007, 1_234_567_890_123_456_789):
            burned = sum(M.mul_div(f, cfg.fee_basis_points, 10_000) for f in fees)
            dons = [(a, M.mul_div(reward, bp, 10_000)) for a, bp in bps]
            payout = reward - sum(m for _, m in dons) + sum(fees) - burned
            h = M.economics_hash(burned, dons, prod, payout)
            ctx.add("I05", "block_economics",
                    {"reward": str(reward), "fees": [str(f) for f in fees],
                     "donation_bp": [{"address": H(a), "bp": bp} for a, bp in bps], "producer": H(prod)},
                    {"total_fee": str(sum(fees)), "burned_fees": str(burned),
                     "donations": [{"address": H(a), "amount": str(m)} for a, m in dons],
                     "forger_payout": str(payout), "hash": H(h)},
                    "burn floors per transaction; donations floor of reward times bp")
    # no donations at all and odd donation basis points
    for bp in (1, 3333, 9999, 10000):
        reward = cfg.reward_tiers[2]
        dons = [(bytes([9]) * 32, M.mul_div(reward, bp, 10_000))]
        payout = reward - dons[0][1]
        ctx.add("I05", "block_economics",
                {"reward": str(reward), "fees": [], "donation_bp": [{"address": H(dons[0][0]), "bp": bp}], "producer": H(prod)},
                {"total_fee": "0", "burned_fees": "0", "donations": [{"address": H(dons[0][0]), "amount": str(dons[0][1])}],
                 "forger_payout": str(payout), "hash": H(M.economics_hash(0, dons, prod, payout))},
                "one donation of %d basis points" % bp)


# =====================================================================================================
# I06
# =====================================================================================================


def gen_I06(ctx: Ctx) -> None:
    def items_for(n, tag="m"):
        return [M.sha256(("%s%d" % (tag, i)).encode()) if i % 3 else bytes([i % 256]) * (i % 5) for i in range(n)]

    for n in list(range(0, 40)) + [53, 63, 64, 65, 100, 127, 128, 129, 150, 255, 256, 257]:
        items = items_for(n)
        r = MK.root(items)
        assert r == M.merkle_root(items)
        ctx.add("I06", "merkle_root", {"items": [H(x) for x in items]}, {"root": H(r)}, "%d items" % n)
    for n, idx in [(1, 0), (2, 0), (2, 1), (3, 2), (5, 0), (5, 4), (7, 3), (8, 7), (9, 8), (16, 5), (33, 32), (53, 12), (100, 99)]:
        items = items_for(n, "p")
        proof = MK.inclusion_proof(items, idx)
        r = MK.root(items)
        assert MK.verify_inclusion(items[idx], proof, r)
        ctx.add("I06", "merkle_proof", {"items": [H(x) for x in items], "index": idx},
                {"root": H(r), "proof": [[s, H(h)] for s, h in proof]}, "item %d of %d" % (idx, n))
        ctx.add("I06", "merkle_verify", {"item": H(items[idx]), "proof": [[s, H(h)] for s, h in proof], "root": H(r)},
                {"valid": True}, "the proof for item %d of %d" % (idx, n))
        other = items[(idx + 1) % n] if n > 1 else b"other"
        if other != items[idx]:
            ctx.add("I06", "merkle_verify", {"item": H(other), "proof": [[s, H(h)] for s, h in proof], "root": H(r)},
                    {"valid": MK.verify_inclusion(other, proof, r)}, "another item with the same proof")
        flipped = [("L" if s == "R" else "R", h) for s, h in proof]
        if proof:
            ctx.add("I06", "merkle_verify", {"item": H(items[idx]), "proof": [[s, H(h)] for s, h in flipped], "root": H(r)},
                    {"valid": MK.verify_inclusion(items[idx], flipped, r)}, "sides swapped")


# =====================================================================================================
# the worlds: signed chains over fixture keys
# =====================================================================================================


class Cat:
    """One catalogued transaction: where it was made and the context it was signed under."""

    def __init__(self, name: str, tx: Tx, world: World, height: int, context: bytes):
        self.name, self.tx, self.world, self.height, self.context = name, tx, world, height, context

    @property
    def sc(self) -> SigContext:
        return SigContext(self.world.chain_id, self.context)

    def t(self) -> bytes:
        return M.encode_t(self.tx, self.sc)

    def u(self) -> bytes:
        return M.encode_u(self.tx, self.sc)


def build_worlds(ctx: Ctx) -> None:
    """The 'tour' chain (three seats; one transaction of every operation but VOTE) and the 'dev53'
    chain (the development genesis of 53 validators, with a VOTE and a round change)."""
    sg, final = ctx.signer, ctx.final
    cat: List[Cat] = []
    ctx.cat = cat

    def keep(name, tx, w, height):
        cat.append(Cat(name, tx, w, height, w.state.genesis_hash if height > 1 else w.ceremony))

    funds = {"dev/val/%d/account" % i: 100 * ONE for i in range(3)}
    for label in ["vec/claim%d" % i for i in range(1, 18)] + ["vec/claimx%d" % i for i in range(3)]:
        funds[label] = 200 * ONE
    w = World(sg, "tour", seats=3, final=final, extra_lines=funds)
    ctx.worlds["tour"] = w
    for i, tx in enumerate(w.txs):
        keep("genesis %s" % M.TYPE_NAMES[tx.kind], tx, w, 1)
    t1 = w.transfer("dev/account/0", [(1000 * ONE, "vec/alice"), (500 * ONE, "vec/bob"), (300 * ONE, "vec/carol"),
                                        (300 * ONE, "vec/dave"), (300 * ONE, "vec/erin"), (400 * ONE, "vec/valnew/account")])
    w.block([t1])
    keep("TRANSFER, first use of the account, six outputs", t1, w, w.state.height)
    t2 = w.transfer("dev/account/0", [(7 * ONE, "vec/alice")], memo="rent for October".encode())
    t2b = w.transfer("dev/account/1", [(11 * ONE + 5, "vec/bob"), (13, "dev/account/2")], fee=None)
    w.block([t2, t2b])
    keep("TRANSFER, later transaction with a memo", t2, w, w.state.height)
    keep("TRANSFER, two outputs", t2b, w, w.state.height)
    t_name = w.name_register("vec/alice", "alice")
    t_ms = w.multisig("vec/bob", 2, ["vec/bm1", "vec/bm2", "vec/bm3"])
    t_rot = w.key_rotate("vec/carol", 0, "vec/carol2")
    w.block([t_name, t_ms, t_rot])
    w.members[w.addr["vec/carol"]] = ["vec/carol2"]
    for n, t in (("NAME_REGISTER, first use of the account", t_name), ("MULTISIG_REGISTER 2-of-3, first use", t_ms),
                 ("KEY_ROTATE of the account key, first use", t_rot)):
        keep(n, t, w, w.state.height)
    al = w.state.accounts[w.addr["vec/alice"]]
    t_claim = w.name_claim("vec/dave", "alice", "vec/alice", al.nonce, 1000)
    w.block([t_claim])
    keep("NAME_CLAIM, first use of the claimant", t_claim, w, w.state.height)
    t_sk = w.second_key("vec/alice", "vec/alice2")
    t_burn = w.burn("vec/bob", 25 * 10**16, signers=[(0, "vec/bm1"), (2, "vec/bm3")])
    w.block([t_sk, t_burn])
    w.members[w.addr["vec/alice"]] = ["vec/alice", "vec/alice2"]
    keep("SECOND_KEY_REGISTER", t_sk, w, w.state.height)
    keep("BURN signed by two members of a multisig account", t_burn, w, w.state.height)
    t_tx3 = w.transfer("vec/alice", [(2 * ONE, "vec/erin")])
    t_bn = w.name_register("vec/bob", "bobname", signers=[(0, "vec/bm1"), (1, "vec/bm2")])
    t_en = w.name_register("vec/erin", "erinname")
    w.block([t_tx3, t_bn, t_en])
    keep("TRANSFER of an account with a second key (two witness entries)", t_tx3, w, w.state.height)
    keep("NAME_REGISTER signed by two members of a multisig account", t_bn, w, w.state.height)
    nv = w.account("vec/valnew/account")
    ck, nk = w.key("vec/valnew/consensus"), w.key("vec/valnew/node")
    t_vreg = w.mk("vec/valnew/account", M.VALIDATOR_REGISTER,
                  {"name": b"newval", "consensus_key": ck, "node_key": nk},
                  pops=[(2, ck, "vec/valnew/consensus"), (3, nk, "vec/valnew/node")])
    w.block([t_vreg])
    keep("VALIDATOR_REGISTER with a name, first use", t_vreg, w, w.state.height)
    t_vu = w.validator_update("dev/val/0/account", 3, "vec/n0b")
    t_vc = w.validator_update("dev/val/1/account", 2, "vec/c1b")
    t_sd = w.share_declare("dev/val/2/account", 1000, 7, "dev/account/1")
    w.block([t_vu, t_vc, t_sd])
    keep("VALIDATOR_UPDATE of the node key", t_vu, w, w.state.height)
    keep("VALIDATOR_UPDATE of the consensus key", t_vc, w, w.state.height)
    keep("SHARE_DECLARE 10 % every 7 days", t_sd, w, w.state.height)
    t_res = w.resign("vec/valnew/account", 0)
    w.block([t_res])
    keep("VALIDATOR_RESIGN, temporary", t_res, w, w.state.height)
    w.res_height = w.state.height
    # the consensus-key change of validator 1 is pending; run the rest of the round and one more, and past
    # the revoke delay (6 blocks) of the resignation
    w.run_to(max(8, w.res_height + 8))

    d = World(sg, "devnet-53", seats=53, nonce=bytes(range(32)), final=final)
    ctx.worlds["devnet-53"] = d
    for tx in d.txs[:2] + d.txs[-1:]:
        keep("genesis %s" % M.TYPE_NAMES[tx.kind], tx, d, 1)
    d.block([d.transfer("dev/account/0", [(4_000_000 * ONE, "vec/voter1"), (1_000_000 * ONE, "vec/voter2"),
                                           (123 * ONE + 456789, "vec/voter3"), (10 * ONE, "vec/voter4"),
                                           (5_000_000 * ONE, "vec/voter5"), (ONE, "vec/edge1"), (ONE, "vec/edge2"),
                                           (ONE, "vec/edge3")])])
    names = ["validator" + chr(97 + i // 26) + chr(97 + i % 26) for i in range(53)]
    t_vote = d.vote("vec/voter1", [(n, 500) for n in names[:20]])
    t_vote2 = d.vote("vec/voter2", [(n, 500) for n in names[10:30]])
    t_vote3 = d.vote("vec/voter3", [(n, 250) for n in names[30:50]] + [(n, 250) for n in names[:20]])
    t_vote5 = d.vote("vec/voter5", [(n, 500) for n in names[40:53]] + [(n, 500) for n in names[:7]])
    t_vote_big = d.vote("dev/account/1", [(n, 500) for n in names[3:23]])
    # three voters that will sit at, one unit above and one unit below the vote-weight threshold
    t_e1 = d.vote("vec/edge1", [(n, 500) for n in names[30:50]])
    t_e2 = d.vote("vec/edge2", [(n, 500) for n in names[31:51]])
    t_e3 = d.vote("vec/edge3", [(n, 500) for n in names[32:52]])
    d.block([t_vote, t_vote2, t_vote3, t_vote5, t_vote_big, t_e1, t_e2, t_e3])
    keep("VOTE for 20 validators of 5 % each", t_vote, d, d.state.height)
    keep("VOTE for 40 validators of 2.5 % each (ascending names)", t_vote3, d, d.state.height)
    # a burn before the snapshot of round 2: the threshold reads issued minus burned
    d.run_to(40)
    d.block([d.burn("dev/account/0", 3 * ONE)])
    d.run_to(52)
    # the last block of round 1: top-ups that leave the three voters exactly at the threshold, one unit above it
    # and one unit below it when the round-2 snapshot is taken after this block.  The supply after the block does
    # not depend on the amounts (only the fees burn), so a trial block with the fixed fees finds the threshold.
    edge = ["vec/edge1", "vec/edge2", "vec/edge3"]
    fee = 10**16

    def topups(amounts):
        n0 = d.state.accounts[d.addr["dev/account/0"]].nonce
        return [d.transfer("dev/account/0", [(amt, who)], fee=fee, nonce=n0 + 1 + i)
                for i, (amt, who) in enumerate(zip(amounts, edge))]

    st52 = d.state
    trial = d.model.forge_block(st52, [], (st52.last_timestamp // d.cfg.block_time + 1) * d.cfg.block_time)
    supply_after = M.supply_now(st52) + trial.header.reward - 3 * d.model.burned_part(fee)
    thr = M.mul_div(supply_after, d.cfg.supply_threshold_bp, 10_000)
    before = [st52.accounts[d.addr[who]].balances[ROOT] for who in edge]
    want = [thr, thr + 1, thr - 1]
    d.block(topups([w - b for w, b in zip(want, before)]))
    st53 = d.state
    assert [st53.accounts[d.addr[who]].balances[ROOT] for who in edge] == want
    assert M.mul_div(M.supply_now(st53), d.cfg.supply_threshold_bp, 10_000) == thr
    d.run_to(56)

    # a three-seat chain with two donation accounts, for the supply counters and the burn of fees
    a1, a2 = address_of(sg.key("dev/account/1")), address_of(sg.key("dev/account/2"))
    cfg = Config(donations=sorted([(a1, 500), (a2, 500)]))
    r = World(sg, "donations", seats=3, final=final, cfg=cfg)
    ctx.worlds["donations"] = r
    r.block([r.transfer("dev/account/0", [(1000 * ONE, "vec/alice")]), r.transfer("dev/account/1", [(ONE, "vec/bob"), (2 * ONE, "vec/carol")])])
    r.block([r.burn("dev/account/0", 3 * ONE), r.transfer("dev/account/2", [(5, "vec/bob")], fee=1000001 * 10**11)])
    r.block([r.transfer("vec/alice", [(10 * ONE, "dev/account/0")], memo=b"back")])
    r.run_to(12)

    # a three-seat chain with skipped slots: missed slots across a round boundary, a producer that forges twice
    # in a round (the secondary reward), rewards and fees that do not divide evenly
    gcfg = Config(donations=sorted([(a1, 333), (a2, 167)]),
                  reward_tiers=(1_800_000_000_000_000_001, 1_900_000_000_000_000_003, 2_000_000_000_000_000_007,
                                2_100_000_000_000_000_009, 2_200_000_000_000_000_011),
                  reward_secondary=1_000_000_000_000_000_013)
    g = World(sg, "gaps", seats=3, final=final, cfg=gcfg)
    ctx.worlds["gaps"] = g
    plan = (
        (3, lambda: [g.transfer("dev/account/0", [(1000 * ONE, "vec/alice")], fee=5 * 10**16 + 7)]),   # misses slots 1 and 2
        (6, lambda: [g.transfer("dev/account/1", [(ONE + 1, "vec/bob")], fee=5 * 10**16 + 3)]),         # misses 4 and 5; same producer again
        (9, lambda: []),                                                                            # first block of round 2, misses 7 and 8
        (10, lambda: [g.burn("dev/account/0", 3 * ONE + 5, fee=0)]),
        (14, lambda: [g.transfer("dev/account/2", [(7, "vec/carol")], fee=5 * 10**16 + 9)]),            # misses 11, 12 and 13
        (15, lambda: []), (16, lambda: []), (23, lambda: []), (24, lambda: []), (25, lambda: []), (31, lambda: []))
    for slot, make in plan:
        g.block(make(), slot=slot)
    g.run_to(14)


def tx_t_hex(c: Cat) -> str:
    return H(c.t())


# =====================================================================================================
# I02, I03, I04, I13: transactions, signing messages, headers, static refusals
# =====================================================================================================

import copy


def static_verdict(t: bytes, cfg: Optional[Config] = None) -> Tuple[Optional[str], Optional[Tx]]:
    """(refusal code or None, the decoded transaction): decoding, then the stateless checks of
    the model; the second implementation (enc) reads every operation and must give the same answer."""
    cfg = cfg or Config()
    code, tx = None, None
    try:
        tx = M.decode_t(t, max_tx_bytes=cfg.max_tx_bytes, max_keys=cfg.multisig_max_keys)
        M.Model(cfg).check_stateless(tx)
    except Refusal as e:
        code = e.code
    # second implementation
    try:
        e2 = E.decode_tx(t, max_tx_bytes=cfg.max_tx_bytes, max_keys=cfg.multisig_max_keys)
        code2 = None
    except E.Refusal as e:
        code2 = e.code
        e2 = None
    if code2 is not None and code is None:
        raise AssertionError("enc refuses (%s) what model accepts" % code2)
    if code is not None and code2 is not None and code != code2:
        raise AssertionError("enc says %s, model says %s" % (code2, code))
    if code is None and code2 is None and tx is not None and e2.txid != M.txid_of(M.encode_u(tx, None)):
        raise AssertionError("txid differs between enc and model")
    return code, tx


def tx_record_checks(c: Cat) -> dict:
    t = c.t()
    tx = M.decode_t(t)
    assert M.encode_t(tx, c.sc) == t, "decode/encode round trip: " + c.name
    u = c.u()
    txid = M.txid_of(u)
    d = E.decode_tx(t)
    assert d.txid == txid and d.t == t and d.u == u, c.name
    assert d.signatures == M.signature_count(tx), c.name
    return {"u": H(u), "w": H(t[len(u):]), "t": H(t), "txid": H(txid), "length": len(t),
            "signatures": M.signature_count(tx)}


def gen_I02(ctx: Ctx) -> None:
    for c in ctx.cat:
        out = tx_record_checks(c)
        fields = R.tx_fields(c.tx)
        ctx.add("I02", "tx_encode", {"fields": fields}, out, c.name)
        ctx.add("I02", "tx_decode", {"t": out["t"]}, {"fields": fields, "txid": out["txid"]}, c.name)
        ctx.add("I02", "tx_id", {"u": out["u"]}, {"txid": out["txid"]}, c.name)
    # the genesis issuance of the largest size and a single-line issuance
    for n in (1, 680):
        lines = [(M.sha256(bytes([i % 256, i // 256])), 1 + i) for i in range(n)]
        lines.sort()
        tx = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": lines})
        sc = SigContext(27668, bytes(32))
        t = M.encode_t(tx, sc)
        d = M.decode_t(t)
        assert E.decode_tx(t).txid == M.txid_of(M.encode_u(tx, sc))
        ctx.add("I02", "tx_encode", {"fields": R.tx_fields(tx)},
                {"u": H(M.encode_u(tx, sc)), "w": "00", "t": H(t), "txid": H(M.txid_of(M.encode_u(tx, sc))),
                 "length": len(t), "signatures": 0}, "GENESIS_ISSUE with %d line(s)" % n)
    # memo variants of a transfer (ASCII, multi-byte UTF-8, the longest memo)
    base = next(c for c in ctx.cat if c.name.startswith("TRANSFER, later"))
    for label, memo in [("empty memo", b""), ("a multi-byte memo", "paid: 5 € / über".encode()),
                        ("the longest memo (255 bytes)", ("m" * 255).encode()),
                        ("a memo of 254 bytes ending in a two-byte character", ("n" * 253 + "é").encode())]:
        c2 = variant(ctx, base, lambda tx, memo=memo: setattr(tx, "memo", memo), labels=["dev/account/0"])
        out = tx_record_checks(c2)
        ctx.add("I02", "tx_encode", {"fields": R.tx_fields(c2.tx)}, out, "TRANSFER with " + label)
    # refusals reached through plain encodings
    refused_I02(ctx)


def variant(ctx: Ctx, base: Cat, mutate, labels: List[str], pops: Optional[List[Tuple[int, bytes, str]]] = None) -> Cat:
    """A copy of a catalogued transaction with `mutate` applied, its proofs and witness signed again
    (by the same seeds) over the new bytes: the result is a transaction whose signatures are valid
    for the bytes it has, so a refusal of it is never a signature refusal."""
    sg = ctx.signer
    tx = copy.deepcopy(base.tx)
    mutate(tx)
    sc = base.sc
    w = base.world
    # proofs
    k, b = tx.kind, tx.body
    if pops is None:
        pops = []
        if k == M.VALIDATOR_REGISTER:
            r1, r2 = b.get("roles", (2, 3))
            pops = [(r1, b["consensus_key"], base.pop_labels[0]), (r2, b["node_key"], base.pop_labels[1])]
        elif k == M.SECOND_KEY_REGISTER:
            pops = [(1, b["key"], base.pop_labels[0])]
        elif k == M.KEY_ROTATE:
            pops = [(b["target"], b["key"], base.pop_labels[0])]
        elif k == M.VALIDATOR_UPDATE:
            pops = [(b["role"], b["key"], base.pop_labels[0])]
    if k == M.VALIDATOR_REGISTER:
        b["consensus_proof"] = sg.sign(pops[0][2], sc.pop_message(pops[0][0], tx.sender, tx.nonce, pops[0][1]))
        b["node_proof"] = sg.sign(pops[1][2], sc.pop_message(pops[1][0], tx.sender, tx.nonce, pops[1][1]))
    elif pops:
        role, key, label = pops[0]
        b["proof"] = sg.sign(label, sc.pop_message(role, tx.sender, tx.nonce, key))
    txid = M.txid_of(M.encode_u(tx, sc))
    msg = sc.tx_message(txid)
    tx.witness = [Entry(e.member, e.key, sg.sign(labels[i], msg)) for i, e in enumerate(base.tx.witness)]
    return Cat(base.name + " (variant)", tx, w, base.height, base.context)


def raw_variant(ctx: Ctx, base: Cat, patch, labels: List[str]) -> bytes:
    """T of a catalogued transaction whose unsigned bytes `patch` rewrites (header fields, type
    numbers), with the witness signed again over the new bytes."""
    sg = ctx.signer
    sc = base.sc
    u = patch(bytearray(M.encode_u(base.tx, sc)))
    msg = sc.tx_message(M.txid_of(bytes(u)))
    wit = M.u8(len(base.tx.witness))
    for i, e in enumerate(base.tx.witness):
        key = e.key or b""
        sig = sg.sign(labels[i], msg)
        wit += M.u8(2) + M.u8(e.member) + M.u16(len(key)) + key + M.u16(len(sig)) + sig
    return bytes(u) + wit


def tx_by_name(ctx: Ctx, prefix: str) -> Cat:
    return next(c for c in ctx.cat if c.name.startswith(prefix))


def pop_labels_of(c: Cat) -> List[str]:
    """The seed labels of the keys whose proofs a catalogued transaction carries."""
    w, tx = c.world, c.tx
    b = tx.body
    keys = []
    if tx.kind == M.VALIDATOR_REGISTER:
        keys = [b["consensus_key"], b["node_key"]]
    elif tx.kind in (M.SECOND_KEY_REGISTER, M.KEY_ROTATE, M.VALIDATOR_UPDATE):
        keys = [b["key"]]
    return [w.kid_label[key_id(k)] for k in keys]


def finish_catalogue(ctx: Ctx) -> None:
    for c in ctx.cat:
        c.pop_labels = pop_labels_of(c)
        c.labels = list(getattr(c.tx, "labels", []))


# the base transactions of the refusal variants, by catalogue name prefix
def refused_I02(ctx: Ctx) -> None:
    base = tx_by_name(ctx, "TRANSFER, later")
    lab = ["dev/account/0"]

    def raw_case(patch, note):
        t = raw_variant(ctx, base, patch, lab)
        code, _ = static_verdict(t)
        if code is None:
            raise AssertionError("expected a refusal: " + note)
        ctx.add("I02", "tx_decode", {"t": H(t)}, {"refusal": code}, note)

    def case(mut, note):
        c2 = variant(ctx, base, mut, lab)
        t = c2.t()
        code, _ = static_verdict(t)
        if code is None:
            raise AssertionError("expected a refusal: " + note)
        ctx.add("I02", "tx_decode", {"t": H(t)}, {"refusal": code}, note)

    def fmt(v):
        def p(u):
            u[0] = v
            return u
        return p

    def typ(g, t):
        def p(u):
            u[1:5] = M.u32(g)
            u[5:7] = M.u16(t)
            return u
        return p

    def nonce(v):
        def p(u):
            u[7:15] = M.u64(v)
            return u
        return p

    raw_case(fmt(2), "format byte 2 is not listed")
    raw_case(fmt(0), "format byte 0 is not listed")
    raw_case(fmt(255), "format byte 255 is not listed")
    for g, t in [(3, 0), (3, 7), (0, 1), (5, 0), (9, 9), (4294967295, 0)]:
        raw_case(typ(g, t), "type %d/%d is reserved" % (g, t))
    for g, t in [(1, 9), (1, 0), (2, 1), (4, 3), (0, 2), (4, 65535)]:
        raw_case(typ(g, t), "type %d/%d is not registered" % (g, t))
    raw_case(nonce(0), "nonce 0 on a transaction other than the issuance")
    case(lambda tx: setattr(tx, "memo", b"\xff\xfe"), "a memo that is not UTF-8")
    case(lambda tx: setattr(tx, "memo", b"\xc3"), "a memo cut inside a character")
    case(lambda tx: tx.body.update(asset=bytes([1]) * 32), "an asset other than ROOT is not accepted")
    case(lambda tx: tx.body.update(lines=[(0, b"\x05" * 32)]), "an output of zero")
    case(lambda tx: tx.body.update(lines=[]), "no outputs")
    case(lambda tx: tx.body.update(lines=[(1, bytes([i % 256, i // 256]) * 16) for i in range(1, 258)]), "257 outputs")
    case(lambda tx: tx.body.update(lines=[(2**127, b"\x01" * 32), (2**127, b"\x02" * 32)]), "outputs whose sum overflows")
    case(lambda tx: tx.body.update(lines=[(2**128 - 1, b"\x01" * 32)]), "the sum with the fee overflows")
    # the length limit
    c2 = variant(ctx, base, lambda tx: tx.body.update(lines=[(1, bytes([i % 256, i // 256]) * 16) for i in range(700)]), lab)
    code, _ = static_verdict(c2.t())
    ctx.add("I02", "tx_decode", {"t": H(c2.t())}, {"refusal": code}, "700 outputs: longer than 32,768 bytes")
    # bytes after the end of a valid transaction
    t = tx_by_name(ctx, "TRANSFER, two").t()
    for extra in (b"\x00", b"\x01\x02\x03"):
        code, _ = static_verdict(t + extra)
        ctx.add("I02", "tx_decode", {"t": H(t + extra)}, {"refusal": code}, "%d byte(s) after the end" % len(extra))


def gen_I13(ctx: Ctx) -> None:
    """Static refusals of every operation's body, by plain encodings of the fields."""
    def case(base_prefix, mut, note, labels=None, cfg=None):
        base = tx_by_name(ctx, base_prefix)
        labs = labels or [l for l in base.labels]
        c2 = variant(ctx, base, mut, labs)
        t = c2.t()
        code, _ = static_verdict(t, cfg)
        if code is None:
            raise AssertionError("expected a refusal: " + note)
        ctx.add("I13", "tx_static_refusal", {"t": H(t)}, {"refusal": code}, note)
        return code

    VR, SK, KR, VU, MS, NR, SD, RS = ("VALIDATOR_REGISTER", "SECOND_KEY_REGISTER", "KEY_ROTATE", "VALIDATOR_UPDATE",
                                       "MULTISIG_REGISTER", "NAME_REGISTER", "SHARE_DECLARE", "VALIDATOR_RESIGN")
    # roles
    for r in (4, 5, 9, 255, 0, 1, 3):
        case(VR, lambda tx, r=r: tx.body.update(roles=(r, 3)), "VALIDATOR_REGISTER, first slot role %d" % r)
    for r in (4, 5, 255, 2, 0):
        case(VR, lambda tx, r=r: tx.body.update(roles=(2, r)), "VALIDATOR_REGISTER, second slot role %d" % r)
    for r in (4, 5, 6, 255, 0, 1):
        case(VU, lambda tx, r=r: tx.body.update(role=r), "VALIDATOR_UPDATE, role %d" % r)
    for tgt in (2, 3, 4, 255):
        case(KR, lambda tx, t=tgt: tx.body.update(target=t), "KEY_ROTATE, target %d" % tgt)
    for kind in (3, 4, 255):
        case(RS, lambda tx, k=kind: tx.body.update(kind=k), "VALIDATOR_RESIGN, kind %d" % kind)
    # names
    for name in (b"", b"Alice", b"alice1", b"al-ice", b"al ice", b"a" * 21, b"\xc3\xa9", b"abc\x00"):
        case(NR, lambda tx, n=name: tx.body.update(name=n), "NAME_REGISTER, name %r" % (name[:24],))
    case(VR, lambda tx: tx.body.update(name=b"Bad1"), "VALIDATOR_REGISTER, a name with a capital and a digit")
    case(VR, lambda tx: tx.body.update(name=b"z" * 21), "VALIDATOR_REGISTER, a name of 21 letters")
    # keys
    zero_t1 = bytes(range(1, 33)) + bytes(1920)
    # SECOND_KEY_REGISTER, KEY_ROTATE and VALIDATOR_UPDATE with a key whose t1 is all zero would need a
    # proof of possession by a key that has no secret: they are on the maintainer's list, not here
    case(MS, lambda tx: tx.body.update(keys=[zero_t1] + tx.body["keys"][1:]), "MULTISIG_REGISTER, a member key whose t1 is all zero")
    # multisig
    case(MS, lambda tx: tx.body.update(threshold=0), "MULTISIG_REGISTER, threshold 0")
    case(MS, lambda tx: tx.body.update(threshold=4), "MULTISIG_REGISTER, threshold above the member count")
    case(MS, lambda tx: tx.body.update(keys=tx.body["keys"][:1]), "MULTISIG_REGISTER, one member")
    case(MS, lambda tx: tx.body.update(keys=[tx.body["keys"][0]] * 2 + tx.body["keys"][2:]), "MULTISIG_REGISTER, a member twice")
    extra = [M.example_key("extra-member-%d" % i) for i in range(3)]
    case(MS, lambda tx: tx.body.update(keys=tx.body["keys"] + extra), "MULTISIG_REGISTER, six members")
    # share declarations
    for bp in (10001, 65535):
        case(SD, lambda tx, bp=bp: tx.body.update(share_bp=bp), "SHARE_DECLARE, %d basis points" % bp)
    for days in (0, 2, 3, 6, 8, 30, 255):
        case(SD, lambda tx, d=days: tx.body.update(days=d), "SHARE_DECLARE, an interval of %d days" % days)
    # transfers and burns
    TR = "TRANSFER, two outputs"
    case(TR, lambda tx: tx.body.update(lines=[(1, b"\x01" * 32), (0, b"\x02" * 32)]), "TRANSFER, a second output of zero")
    case(TR, lambda tx: tx.body.update(asset=bytes([7]) * 32), "TRANSFER, an unknown asset id")
    case(TR, lambda tx: tx.body.update(asset=bytes(31) + b"\x01"), "TRANSFER, an asset id that differs from ROOT in the last byte")
    BU = "BURN signed by"
    case(BU, lambda tx: tx.body.update(amount=0), "BURN, amount zero", labels=["vec/bm1", "vec/bm3"])
    case(BU, lambda tx: tx.body.update(asset=bytes([1]) + bytes(31)), "BURN, an unknown asset id", labels=["vec/bm1", "vec/bm3"])
    # votes (the milestone values 20 to 53 entries, 500 bp, 1,280 bytes)
    vote = tx_by_name(ctx, "VOTE for 20")
    vn = ["validator" + chr(97 + i // 26) + chr(97 + i % 26) for i in range(53)]
    vlab = ["vec/voter1"]   # the voter's own key signs the changed vote

    def vcase(entries, note):
        c2 = variant(ctx, vote, lambda tx: tx.body.update(entries=[(n.encode(), bp) for n, bp in entries]), vlab)
        t = c2.t()
        code, _ = static_verdict(t)
        if code is None:
            raise AssertionError("expected a refusal: " + note)
        ctx.add("I13", "tx_static_refusal", {"t": H(t)}, {"refusal": code}, note)

    vcase([(n, 500) for n in vn[:19]], "VOTE, 19 entries")
    vcase([(n, 500) for n in vn[:1]], "VOTE, one entry")
    vcase([(n, 500) for n in vn[:19]] + [(vn[19], 0)], "VOTE, a share of zero")
    vcase([(n, 501) for n in vn[:20]], "VOTE, a share above 500 basis points")
    vcase([(n, 500) for n in vn[:19]] + [(vn[19], 400)], "VOTE, shares that sum to 9,900")
    vcase([(n, 400) for n in vn[:20]], "VOTE, shares that sum to 8,000")
    vcase(list(reversed([(n, 500) for n in vn[:20]])), "VOTE, entries not in increasing order")
    vcase([(vn[0], 500)] * 20, "VOTE, one validator twice")
    vcase([(n, 100) for n in vn[:53]] + [("validatorcb", 100)], "VOTE, 54 entries")
    vcase([(n, 500) for n in vn[:19]] + [("Validator", 500)], "VOTE, a name with a capital")
    vcase([(("q" * 19) + chr(97 + i), 100) for i in range(26)] + [(("r" * 19) + chr(97 + i), 100) for i in range(26)],
          "VOTE, 52 entries of 20-letter names: more than 1,280 bytes")
    # genesis issuance shapes
    sc = SigContext(27668, bytes(32))

    def issue(lines, note, **kw):
        tx = Tx(0, 0, kw.get("nonce", 0), kw.get("sender", ZERO32), kw.get("fee", 0),
                {"asset": kw.get("asset", ROOT), "lines": lines})
        t = M.encode_t(tx, sc)
        code, _ = static_verdict(t)
        if code is None:
            raise AssertionError(note)
        ctx.add("I13", "tx_static_refusal", {"t": H(t)}, {"refusal": code}, note)

    a, b_, c_ = bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32
    issue([], "GENESIS_ISSUE, no lines")
    issue([(b_, 1), (a, 1)], "GENESIS_ISSUE, recipients not increasing")
    issue([(a, 1), (a, 2)], "GENESIS_ISSUE, one recipient twice")
    issue([(a, 0)], "GENESIS_ISSUE, an amount of zero")
    issue([(a, 1)], "GENESIS_ISSUE, nonce 1", nonce=1)
    issue([(a, 1)], "GENESIS_ISSUE, a sender other than zero", sender=bytes([9]) * 32)
    issue([(a, 1)], "GENESIS_ISSUE, a fee", fee=1)
    issue([(a, 1)], "GENESIS_ISSUE, an asset other than ROOT", asset=bytes([5]) * 32)
    lines = sorted((M.sha256(bytes([i % 256, i // 256])), 1) for i in range(681))
    issue(lines, "GENESIS_ISSUE, 681 lines (longer than 32,768 bytes)")



def gen_I03(ctx: Ctx) -> None:
    sg = ctx.signer
    ceremony = ctx.worlds["tour"].ceremony
    ghash = ctx.worlds["tour"].state.genesis_hash
    # every signing tag, with chain ids and both kinds of context
    digest = M.sha256(b"a digest")
    for tag in T.SIGNING_TAGS:
        for chain_id in (27668, 17668, 7668, 0, 2**64 - 1):
            for cname, cx in (("genesis hash", ghash), ("ceremony id", ceremony)):
                m = T.sm(tag, chain_id, cx, digest)
                assert m == M.sm(tag, chain_id, cx, digest)
                if chain_id in (27668, 2**64 - 1) or cname == "genesis hash" and chain_id == 7668:
                    ctx.add("I03", "signing_message",
                            {"tag": tag, "chain_id": str(chain_id), "context": H(cx), "digest": H(digest)},
                            {"message": H(m)}, "%s, chain %d, %s" % (tag, chain_id, cname))
    longest = max(T.SIGNING_TAGS, key=len)
    ctx.add("I03", "signing_message", {"tag": longest, "chain_id": "27668", "context": H(ghash), "digest": H(bytes([0xAA]) * 32)},
            {"message": H(T.sm(longest, 27668, ghash, bytes([0xAA]) * 32))}, "the longest signing tag (%d bytes)" % len(longest))
    # transactions: the signing message of each catalogued transaction
    for c in ctx.cat:
        t = c.t()
        txid = M.txid_of(c.u())
        m = E.tx_signing_message(txid, c.world.chain_id, c.context)
        assert m == c.sc.tx_message(txid)
        ctx.add("I03", "tx_signing_message", {"t": H(t), "chain_id": str(c.world.chain_id), "context": H(c.context)},
                {"txid": H(txid), "message": H(m)}, c.name + (" (ceremony id as context)" if c.height == 1 else ""))
    # proofs of possession of the catalogued key operations
    for c in ctx.cat:
        b, tx = c.tx.body, c.tx
        items = []
        if tx.kind == M.VALIDATOR_REGISTER:
            items = [(b.get("roles", (2, 3))[0], b["consensus_key"]), (b.get("roles", (2, 3))[1], b["node_key"])]
        elif tx.kind == M.SECOND_KEY_REGISTER:
            items = [(1, b["key"])]
        elif tx.kind == M.KEY_ROTATE:
            items = [(b["target"], b["key"])]
        elif tx.kind == M.VALIDATOR_UPDATE:
            items = [(b["role"], b["key"])]
        for role, key in items[:2]:
            msg = E.pop_signing_message(role, tx.sender, tx.nonce, 2, key, c.world.chain_id, c.context)
            assert msg == c.sc.pop_message(role, tx.sender, tx.nonce, key)
            ctx.add("I03", "pop_signing_message",
                    {"role": role, "account": H(tx.sender), "nonce": str(tx.nonce), "public_key": H(key),
                     "chain_id": str(c.world.chain_id), "context": H(c.context)},
                    {"digest": H(E.pop_digest(role, tx.sender, tx.nonce, 2, key)), "message": H(msg)},
                    "proof of possession, role %d, %s" % (role, c.name))
    for role in (0, 1, 2, 3):
        key = sg.key("vec/alice")
        acct = address_of(key)
        msg = E.pop_signing_message(role, acct, 1, 2, key, 27668, ghash)
        ctx.add("I03", "pop_signing_message",
                {"role": role, "account": H(acct), "nonce": "1", "public_key": H(key), "chain_id": "27668", "context": H(ghash)},
                {"digest": H(E.pop_digest(role, acct, 1, 2, key)), "message": H(msg)}, "role %d over a fixed key" % role)
    # name-transfer authorizations
    claim = tx_by_name(ctx, "NAME_CLAIM")
    b = claim.tx.body
    msg = E.name_transfer_signing_message(b["name"].decode(), b["holder"], claim.tx.sender, b["holder_nonce"], b["expiry"],
                                          claim.world.chain_id, claim.context)
    assert msg == claim.sc.name_transfer_message(b["name"], b["holder"], claim.tx.sender, b["holder_nonce"], b["expiry"])
    for name, holder_nonce, expiry in [("alice", b["holder_nonce"], b["expiry"]), ("a", 0, 0), ("abcdefghijklmnopqrst", 2**64 - 1, 2**32 - 1),
                                       ("zz", 1, 1)]:
        holder, recip = b["holder"], claim.tx.sender
        m2 = E.name_transfer_signing_message(name, holder, recip, holder_nonce, expiry, 27668, claim.context)
        ctx.add("I03", "name_transfer_signing_message",
                {"name": name, "holder": H(holder), "recipient": H(recip), "holder_nonce": str(holder_nonce), "expiry": expiry,
                 "chain_id": "27668", "context": H(claim.context)},
                {"digest": H(E.name_transfer_digest(name, holder, recip, holder_nonce, expiry)), "message": H(m2)},
                "name-transfer authorization")
    # off-chain messages: the digest is plain SHA-256 of the text
    for text in ["", "hello", "Sign in to the exchange: nonce 42", "café € \U0001F600", "a" * 255, "line1\nline2", "\u0000"]:
        d = E.message_digest(text)
        m = E.message_signing_message(text, 27668, ghash)
        assert m == T.sm(T.SIGN_MESSAGE, 27668, ghash, d)
        ctx.add("I03", "message_signing_message", {"text": text, "chain_id": "27668", "context": H(ghash)},
                {"digest": H(d), "message": H(m)}, "off-chain message of %d bytes" % len(text.encode()))
    # witnesses
    for c in ctx.cat:
        if not c.tx.witness:
            continue
        entries = [{"member": e.member, "public_key": H(e.key) if e.key else None, "signature": H(e.sig)} for e in c.tx.witness]
        wb = E.encode_witness([(e.member, e.key, e.sig) for e in c.tx.witness])
        assert wb == M.encode_w(c.tx, c.sc, M.txid_of(c.u()))
        ctx.add("I03", "witness_encode", {"entries": entries}, {"witness": H(wb), "length": len(wb)}, c.name)
    # valid signatures over messages of several sizes
    labels = ["vec/" + n for n in KEY_NAMES] + ["dev/val/%d/consensus" % i for i in range(0, 12)]
    sizes = [0, 1, 31, 32, 33, 64, 100, 255, 256, 1000, 4096]
    for i, label in enumerate(labels):
        n = sizes[i % len(sizes)]
        message = stream_bytes("signature message %d" % i, n)
        sig = sg.sign(label, message)
        ctx.add("I03", "signature_verify", {"public_key": H(sg.key(label)), "message": H(message), "signature": H(sig)},
                {"valid": True}, "%s signs %d bytes, empty context" % (label, n))


def header_fields(h: M.Header) -> dict:
    return {"header_version": h.version, "timestamp": h.timestamp, "height": h.height, "previous_block": H(h.previous),
            "number_of_transactions": h.number_of_transactions, "total_fee": str(h.total_fee), "reward": str(h.reward),
            "payload_length": h.payload_length, "payload_root": H(h.payload_root), "witness_root": H(h.witness_root),
            "economics_hash": H(h.economics_hash), "producer": H(h.producer),
            "max_height_previously_forged": h.max_height_previously_forged, "max_height_prevoted": h.max_height_prevoted,
            "validator_set_hash": H(h.validator_set_hash)}


def header_from_fields(f: dict) -> dict:
    return {"header_version": f["header_version"], "timestamp": f["timestamp"], "height": f["height"],
            "previous_block": bytes.fromhex(f["previous_block"]), "number_of_transactions": f["number_of_transactions"],
            "total_fee": int(f["total_fee"]), "reward": int(f["reward"]), "payload_length": f["payload_length"],
            "payload_root": bytes.fromhex(f["payload_root"]), "witness_root": bytes.fromhex(f["witness_root"]),
            "economics_hash": bytes.fromhex(f["economics_hash"]), "producer": bytes.fromhex(f["producer"]),
            "max_height_previously_forged": f["max_height_previously_forged"], "max_height_prevoted": f["max_height_prevoted"],
            "validator_set_hash": bytes.fromhex(f["validator_set_hash"])}


def header_verdict(raw: bytes, listed=(1,)) -> Tuple[Optional[str], Optional[dict]]:
    """The first refusal of a header read, or None and the fields, in the order of blocks.md: the
    version byte (version list), then the 249 header bytes (length), then the finality fields and
    the set hash (reserved fields), and only then bytes left over after the header.  The model reads
    the same bytes: it must give the same version refusal and the same round trip."""
    want = 249
    reader = E.Reader(raw)
    try:
        fields = E.read_header(reader, listed_versions=listed)
    except E.Refusal as e:
        if e.code == "header_version_unlisted" and raw[0] == 1 and listed == (1,):
            raise AssertionError("version 1 refused")
        return e.code, None
    if reader.left():
        return "trailing_bytes", None
    assert len(raw) == want
    h1 = M.decode_header(raw)
    if h1.encode() != raw or E.encode_header(fields) != raw:
        raise AssertionError("header round trip")
    return None, fields


def gen_I04(ctx: Ctx) -> None:
    tour, d = ctx.worlds["tour"], ctx.worlds["devnet-53"]
    # headers of real blocks
    blocks = [(tour, i) for i in range(len(tour.blocks))] + [(d, 0), (d, 1), (d, 2), (d, 3), (d, 20), (d, 54), (d, 55)]
    for w, i in blocks:
        blk = w.blocks[i]
        hdr = blk.header
        raw = hdr.encode()
        bid = hdr.block_id()
        assert bid == E.block_id(raw)
        ctx.add("I04", "header_encode", {"fields": header_fields(hdr)},
                {"header": H(raw), "block_id": H(bid), "length": len(raw)},
                "%s block %d, %d-byte header" % (w.name, i + 1, len(raw)))
        code, h = header_verdict(raw)
        assert code is None
        ctx.add("I04", "header_decode", {"header": H(raw), "listed_versions": [1]},
                {"fields": header_fields(hdr), "block_id": H(hdr.block_id())}, "decode of %s block %d" % (w.name, i + 1))
    # extreme values
    fields = {"header_version": 1, "timestamp": 2**32 - 1, "height": 2**32 - 1, "previous_block": bytes([0xFF]) * 32,
              "number_of_transactions": 150, "total_fee": 2**128 - 1, "reward": 2**128 - 1, "payload_length": 4194304,
              "payload_root": bytes([1]) * 32, "witness_root": bytes([2]) * 32, "economics_hash": bytes([3]) * 32,
              "producer": bytes([4]) * 32, "max_height_previously_forged": 0, "max_height_prevoted": 0,
              "validator_set_hash": bytes(32)}
    raw = E.encode_header(fields)
    hdr = M.decode_header(raw)
    ctx.add("I04", "header_encode", {"fields": header_fields(hdr)},
            {"header": H(raw), "block_id": H(E.block_id(raw)), "length": len(raw)}, "largest field values, %d-byte header" % len(raw))
    # refusals of a header read
    good = tour.blocks[1].header.encode()
    cases = []
    for v in (0, 2, 3, 255):
        cases.append((bytes([v]) + good[1:], (1,), "version byte %d is not listed" % v))
    cases.append((good, (2,), "the list of versions at this height holds only 2"))
    cases.append((good[:248], (1,), "248 bytes"))
    cases.append((good[:100], (1,), "100 bytes"))
    cases.append((b"", (1,), "no bytes"))
    cases.append((good + b"\x00", (1,), "250 bytes"))
    cases.append((good[:217], (1,), "217 bytes read as a 249-byte header"))
    # two faults in one header: the version byte is judged first, then the length, then the
    # reserved fields, then bytes left over
    cases.append((bytes([2]) + good[1:100], (1,), "version 2 and 100 bytes: the version is judged first"))
    cases.append((bytes([2]) + good[1:] + b"\x00", (1,), "version 2 and 250 bytes: the version is judged first"))
    raw = bytearray(good + b"\x00")
    raw[213] = 1
    cases.append((bytes(raw), (1,), "max_height_prevoted nonzero and 250 bytes: the reserved field is judged first"))
    raw = bytearray(good[:248])
    raw[213] = 1
    cases.append((bytes(raw), (1,), "max_height_prevoted nonzero and 248 bytes: the length is judged first"))
    for off, nm in ((213, "max_height_previously_forged"), (217 - 4, "max_height_prevoted")):
        raw = bytearray(good)
        raw[off] = 1
        cases.append((bytes(raw), (1,), "%s nonzero" % nm))
    raw = bytearray(good)
    raw[217] = 7
    cases.append((bytes(raw), (1,), "validator_set_hash nonzero"))
    for raw, listed, note in cases:
        code, _ = header_verdict(raw, listed)
        assert code is not None, note
        ctx.add("I04", "header_decode", {"header": H(raw), "listed_versions": list(listed)},
                {"refusal": code}, note)
    # block decode of whole blocks, and roots
    for w, i in [(tour, 0)] + [(tour, j) for j in range(1, len(tour.blocks)) if tour.blocks[j].txs] + [(d, 0), (d, 1), (d, 2)]:
        blk = w.blocks[i]
        sc = SigContext(w.chain_id, w.ceremony if i == 0 else w.state.genesis_hash)
        raw = blk.encode(sc)
        dec = E.decode_block(raw)
        assert dec["block_id"] == blk.header.block_id()
        ctx.add("I04", "block_decode", {"block": H(raw)},
                {"header": header_fields(blk.header), "block_id": H(dec["block_id"]),
                 "transactions": [H(M.txid_of(M.encode_u(t, sc))) for t in blk.txs],
                 "witness_length": len(blk.witness)}, "%s block %d" % (w.name, i + 1))
        ts = [M.encode_t(t, sc) for t in blk.txs]
        pr = MK.payload_root([M.txid_of(M.encode_u(t, sc)) for t in blk.txs])
        wr = MK.witness_root([M.encode_w(t, sc, M.txid_of(M.encode_u(t, sc))) for t in blk.txs])
        assert pr == blk.header.payload_root and wr == blk.header.witness_root
        ctx.add("I04", "block_roots", {"transactions": [H(t) for t in ts]},
                {"payload_root": H(pr), "witness_root": H(wr), "payload_length": sum(len(t) for t in ts)},
                "%s block %d" % (w.name, i + 1))
    ctx.add("I04", "block_roots", {"transactions": []},
            {"payload_root": H(MK.root([])), "witness_root": H(MK.root([])), "payload_length": 0}, "an empty block")
    # block refusals by plain encodings: a count above the frames, bytes after the last frame, a signed genesis witness
    blk = tour.blocks[1]
    sc = SigContext(tour.chain_id, tour.state.genesis_hash)

    def resign(b: M.Block) -> M.Block:
        # the producer signs the new header (a valid signature over the bytes the block has)
        prod = b.header.producer
        label = "dev/val/%d/consensus" % tour.val_index[prod]
        sig = ctx.signer.sign(label, sc.block_message(b.header.block_id()))
        b.witness = M.block_witness(sig)
        return b

    b2 = copy.deepcopy(tour.blocks[2])
    b2.header.number_of_transactions += 1
    raw = resign(b2).encode(sc)
    c, _ = run_refusal(lambda: E.decode_block(raw))
    ctx.add("I04", "block_decode", {"block": H(raw)}, {"refusal": _}, "the header counts one transaction more than the frames hold")
    raw0 = tour.blocks[2].encode(sc)
    c, v = run_refusal(lambda: E.decode_block(raw0 + b"\x00"))
    ctx.add("I04", "block_decode", {"block": H(raw0 + b"\x00")}, {"refusal": v}, "a byte after the last frame")
    b3 = copy.deepcopy(tour.blocks[2])
    b3.header.version = 2
    raw = resign(b3).encode(sc)
    c, v = run_refusal(lambda: E.decode_block(raw))
    ctx.add("I04", "block_decode", {"block": H(raw)}, {"refusal": v}, "header version 2")
# =====================================================================================================
# stateful cases: a block of valid encodings judged against the state after some height
# =====================================================================================================


def block_raw_at(w: World, blk: M.Block, st: M.State) -> bytes:
    return blk.encode(SigContext(w.chain_id, st.genesis_hash))


def apply_case(ctx: Ctx, cls: str, w: World, at: int, txs: List[Tx], note: str, expect: Optional[str] = "?",
               slot: Optional[int] = None, producer: Optional[bytes] = None) -> Optional[str]:
    """A block of `txs` judged against the state after `at` blocks: the record holds the block and
    the model's verdict (the first refusal, or the digest of the state after it).  `slot` and `producer`
    default to the next slot and the validator scheduled for it."""
    st = w.states[at - 1]
    blk = w.forge(txs, slot=slot, producer=producer, state=st)
    raw = block_raw_at(w, blk, st)
    try:
        new, res = w.model.apply_block(st, blk)
        out = {"accepted": True, "block_id": H(res.block_id), "csd2_height_digest": H(M.csd2(new).height_digest)}
        code = None
    except Refusal as e:
        out = {"refusal": e.code}
        code = e.code
    if expect != "?" and code != expect:
        ctx.mismatches.append("%s: expected %s, got %s" % (note, expect, code))
    ctx.add(cls, "block_apply", {"chain": w.name, "after_height": at, "block": H(raw)}, out, note)
    return code


def gen_I07(ctx: Ctx) -> None:
    w, d = ctx.worlds["tour"], ctx.worlds["devnet-53"]
    names = ["a", "alice", "abcdefghijklmnopqrst", "z", "validatoraa", "iceroot", "heartwood", "admin", "name", "ab" * 10,
             "abcdefghijklmnopqrstu", "", "Alice", "alice1", "al-ice", "al ice", "aé", "ALICE", "1", "a_b", "abc def",
             "äö", "a" * 20, "a" * 21, "a" * 255, "zzzzzzzzzzzzzzzzzzzz", "nul", "q"]
    names += ["".join(chr(97 + (i * 7 + j * 3) % 26) for j in range(1 + i % 20)) for i in range(20)]
    names += ["name" + str(i) for i in range(5)] + ["n" * k for k in (1, 19, 20, 21)]
    names += ["a-", "-a", "a.b", "a/b", "a\\b", " a", "a "]
    names += ["a`b", "a{b", "`", "{", "@", "[", "a@b", "a[b", "ab`", "{ab", "a\x7fb", "a\x80b"]
    names += ["a" + chr(c) + "b" for c in (0x40, 0x5b, 0x60, 0x7b, 0x2f, 0x3a)] + ["`" + "a" * 19, "a" * 19 + "{"]
    for n in names:
        b = n.encode("utf-8")
        ok, v = run_refusal(lambda b=b: E.check_name(b))
        ok2, v2 = run_refusal(lambda b=b: M.check_name_syntax(b))
        assert ok == ok2 and (ok or v == v2), n
        ctx.add("I07", "name_syntax", {"name": b.hex(), "text": n if n.isascii() else None},
                {"accepted": True} if ok else {"refusal": v}, "name of %d byte(s)" % len(b))
    # registrations judged against the tour chain (the names 'alice', 'bobname', 'erinname' exist after block 7)
    def reg(at, sender, name, note, expect):
        apply_case(ctx, "I07", w, at, [w.name_register(sender, name, state=w.states[at - 1])], note, expect)

    reg(3, "vec/erin", "erinname", "a free name", None)
    reg(3, "vec/erin", "admin", "a reserved name", "name_reserved")
    for n in ("support", "official", "root", "validator", "system"):
        reg(3, "vec/erin", n, "the reserved name " + n, "name_reserved")
    for n in ("myiceroot", "iceroots", "xheartwoodx", "iceroot", "heartwood"):
        reg(3, "vec/erin", n, "a name that holds a protected word: " + n, "name_forbidden_substring")
    reg(3, "vec/erin", "validatoraa", "a validator's name", "name_taken")
    reg(4, "vec/erin", "alice", "a name that is held", "name_taken")
    reg(4, "vec/dave", "alicee", "a name one letter longer than a held name", None)
    reg(4, "vec/alice", "another", "an account that holds a name", "already_has_name")
    reg(8, "vec/carol", "erinname", "a name registered in an earlier block of the chain", "name_taken")
    # at height 1 the substring rule does not apply (genesis); one registration of a plain name after genesis
    reg(2, "vec/carol", "carolname", "a name after genesis", None)
    # two registrations of one name in one block
    st = w.states[2]
    a1 = w.name_register("vec/carol", "sharedname", state=st)
    a2 = w.name_register("vec/erin", "sharedname", state=st)
    apply_case(ctx, "I07", w, 3, [a1, a2], "the second of two registrations of one name in a block", "name_taken")
    # a validator account takes a name when it already has one
    st = d.states[1]
    t = d.name_register("dev/val/0/account", "mynamee", state=st)
    apply_case(ctx, "I07", d, 2, [t], "a validator account (its name is its own) registers another name", "already_has_name")
    # a 20-letter name and a 1-letter name
    reg(3, "vec/erin", "abcdefghijklmnopqrst", "a name of 20 letters", None)
    reg(3, "vec/erin", "a", "a name of 1 letter", None)
    reg(3, "vec/erin", "iceroo", "a prefix of a protected word", None)
    reg(3, "vec/erin", "heartwoo", "a prefix of the other protected word", None)
    # the banned roots of the list in force (names.md, section 4): a root anywhere in the name
    roots = BANNED.load_list()
    for n, note in (("xscammerx", "a banned root in the middle"), (roots[0] + "x", "a banned root at the start"),
                    ("x" + roots[1], "a banned root at the end"), (roots[2], "a name that is a banned root"),
                    ("a" + roots[3] + "b", "a banned root between letters")):
        reg(3, "vec/erin", n, note, "name_banned")
    reg(3, "vec/erin", "scamme", "a name one letter short of a banned root", None)
    reg(3, "vec/erin", "adminx", "a reserved name inside a longer name", None)
    reg(3, "vec/erin", "iceroot" + roots[0], "a protected word and a banned root: the substring rule comes first", "name_forbidden_substring")
    reg(3, "vec/erin", "admin", "a reserved name that is not a banned root: the reserved rule", "name_reserved")
    # the roots of the list are all refused by the model; no name of the checked examples hits one
    for n in ("alice", "abcdefghijklmnopqrst", "validatoraa", "iceroo", "rootbeer", "administrator"):
        assert BANNED.banned_root(n.encode("ascii"), roots) is None, n


def gen_I08(ctx: Ctx) -> None:
    d = ctx.worlds["devnet-53"]
    names = ["validator" + chr(97 + i // 26) + chr(97 + i % 26) for i in range(53)]
    for bal, bps in [(10**18, [500] * 20), (123 * 10**18 + 456789, [250] * 40), (7, [500] * 20), (10**18 + 3, [300] * 33 + [100]),
                     (0, [500] * 20), (1, [500] * 20), (19, [500] * 20), (999999999999999999, [500] * 20),
                     (5_000_000 * 10**18, [250] * 40), (2**127, [189] * 52 + [172]), (10**26, [500] * 20),
                     (31, [2500] * 4), (100, [3333, 3333, 3334]), (101, [3333, 3333, 3334]), (2, [5000, 5000]),
                     (3, [5000, 5000]), (11, [10000]), (12345678901234567890, [123, 456, 789, 8632])]:
        sh = M.split_shares(bal, bps)
        assert sum(sh) == bal
        ctx.add("I08", "vote_split", {"balance": str(bal), "basis_points": bps}, {"shares": [str(x) for x in sh]},
                "%d basis-point entries over a balance of %d" % (len(bps), bal))
    for n in range(1, 15):
        bal = 7 * n + 3 + (n % 3) * 10**17
        sh = M.split_shares(bal, [500] * 20)
        ctx.add("I08", "vote_split", {"balance": str(bal), "basis_points": [500] * 20}, {"shares": [str(x) for x in sh]},
                "20 entries of 5 percent over %d base units" % bal)
    # state rules
    def vote(at, sender, entries, note, expect, **kw):
        st = d.states[at - 1]
        apply_case(ctx, "I08", d, at, [d.vote(sender, entries, state=st, **kw)], note, expect)

    n20 = [(n, 500) for n in names[:20]]
    vote(2, "vec/voter4", n20, "a vote by a holder of 10 ROOT", None)
    vote(2, "vec/voter1", n20, "a first vote", None)
    vote(3, "vec/voter1", n20, "the same vote again", "vote_unchanged")
    vote(3, "vec/voter1", [(n, 500) for n in names[1:21]], "a changed vote", None)
    vote(3, "vec/voter1", [], "a withdrawal", None)
    vote(3, "vec/voter4", [], "a withdrawal without a vote", "no_vote_to_withdraw")
    vote(3, "vec/voter1", [(n, 500) for n in names[:19]] + [("nosuchvalidator", 500)], "a vote for a name that is no validator", "unknown_validator")
    vote(2, "dev/val/0/account", n20, "a validator account votes", "validator_cannot_vote")
    # resigned validators may be voted for
    # registering as a validator while voting
    st = d.states[2]
    ck, nk = d.key("vec/vv/consensus"), d.key("vec/vv/node")
    tx = d.mk("vec/voter1", M.VALIDATOR_REGISTER, {"name": b"votingvalidator", "consensus_key": ck, "node_key": nk},
              pops=[(2, ck, "vec/vv/consensus"), (3, nk, "vec/vv/node")], state=st)
    apply_case(ctx, "I08", d, 3, [tx], "a voter registers as a validator", "has_active_vote")
    # the snapshots of the vote weights, after the blocks that end rounds
    for at in (1, 2, 3, 4, 10, 20, 52, 53, 54, 56):
        st = d.states[at - 1]
        weights = d.model.vote_weights(st)
        thr = M.mul_div(M.supply_now(st), d.cfg.supply_threshold_bp, 10_000)
        by_name = sorted((st.validators[a].name.decode(), wgt) for a, wgt in weights.items())
        ranked = sorted((a for a, v in st.validators.items() if v.status == 0), key=lambda a: (-weights.get(a, 0), a))
        ctx.add("I08", "vote_weights", {"chain": d.name, "after_height": at},
                {"threshold": str(thr), "weights": [{"validator": n, "weight": str(x)} for n, x in by_name],
                 "ranking": [st.validators[a].name.decode() for a in ranked]},
                "the snapshot taken from the state after block %d" % at)


def gen_I13_stateful(ctx: Ctx) -> None:
    w = ctx.worlds["tour"]

    def case(at, builder, note, expect):
        st = w.states[at - 1]
        apply_case(ctx, "I13", w, at, builder(st), note, expect)

    # keys
    case(3, lambda st: [w.second_key("vec/erin", "vec/erin2", state=st)], "a second key on a fresh account", None)
    case(8, lambda st: [w.second_key("vec/alice", "vec/alice3", state=st)], "a second key when one exists", "second_key_exists")
    case(8, lambda st: [w.second_key("vec/bob", "vec/bob2", signers=[(0, "vec/bm1"), (1, "vec/bm2")], state=st)],
         "a second key on a multisig account", "multisig_account")
    case(3, lambda st: [w.second_key("vec/erin", "vec/erin", state=st)], "a second key equal to the account key", "key_equals_account_key")
    case(3, lambda st: [w.second_key("vec/erin", "dev/val/0/consensus", state=st)], "a second key that is a validator's consensus key", "key_is_validator_key")
    case(3, lambda st: [w.second_key("vec/erin", "dev/account/0", state=st)], "a second key that is another account's key", "key_in_use")
    case(8, lambda st: [w.key_rotate("vec/alice", 1, "vec/alice4", state=st)], "a rotation of the second key to a new key", None)
    case(8, lambda st: [w.key_rotate("vec/erin", 1, "vec/erin5", state=st)], "a rotation of a second key that does not exist", "no_second_key")
    case(8, lambda st: [w.key_rotate("vec/erin", 0, "vec/erin")], "a rotation to the key already held", "key_unchanged")
    case(3, lambda st: [w.key_rotate("vec/erin", 0, "vec/erin6", state=st)], "a rotation of the account key", None)
    # multisig
    case(3, lambda st: [w.multisig("vec/erin", 2, ["vec/em1", "vec/em2"], state=st)], "a 2-of-2 multisig", None)
    case(3, lambda st: [w.multisig("vec/erin", 1, ["vec/erin", "vec/em2"], state=st)], "a member equal to the account key", "key_equals_account_key")
    case(3, lambda st: [w.multisig("vec/erin", 1, ["dev/account/0", "vec/em2"], state=st)], "a member that is another account's key", "key_in_use")
    case(8, lambda st: [w.multisig("vec/alice", 2, ["vec/em1", "vec/em2"], signers=[(0, "vec/alice"), (1, "vec/alice2")], state=st)],
         "a multisig replaces the account key and the second key", None)
    # transfers and balances
    case(3, lambda st: [w.transfer("vec/erin", [(10_000 * ONE, "vec/dave")], state=st)], "a transfer above the balance", "insufficient_balance")
    case(3, lambda st: [w.transfer("vec/erin", [(ONE, "vec/dave")], fee=1, state=st)], "a fee below the floor", "fee_too_low")
    case(3, lambda st: [w.transfer("vec/erin", [(ONE, "vec/dave")], nonce=5, state=st)], "a nonce that skips", "bad_nonce")
    case(8, lambda st: [w.transfer("vec/alice", [(ONE, "vec/dave")], state=st), w.transfer("vec/alice", [(2 * ONE, "vec/dave")], nonce=w.states[7].accounts[w.addr["vec/alice"]].nonce + 1, state=st)],
         "the same nonce twice in a block", "bad_nonce")
    case(3, lambda st: [w.transfer("vec/erin", [(ONE, "vec/dave")], state=st)], "a transfer of 1 ROOT", None)
    case(3, lambda st: [w.transfer("vec/erin", [(ONE, "vec/erin")], state=st)], "a transfer to oneself", None)
    case(3, lambda st: [w.burn("vec/erin", 20_000_000_000_000_000, state=st)], "a burn of the minimum", None)
    case(3, lambda st: [w.burn("vec/erin", 19_999_999_999_999_999, state=st)], "a burn below the minimum", "burn_below_minimum")
    # a wrong nonce and too little balance: the nonce is judged first, for a transfer and for a burn alike
    case(3, lambda st: [w.transfer("vec/erin", [(10_000 * ONE, "vec/dave")], nonce=9, state=st)],
         "a transfer with a wrong nonce and too little balance", "bad_nonce")
    case(3, lambda st: [w.burn("vec/erin", 10_000 * ONE, nonce=9, state=st)],
         "a burn with a wrong nonce and too little balance", "bad_nonce")
    case(3, lambda st: [w.burn("vec/erin", 10_000 * ONE, state=st)], "a burn above the balance", "insufficient_balance")
    # a first-use key that an earlier multisig record names as a member: the account can still send (operations.md, section 6)
    case(10, lambda st: [w.transfer("dev/account/0", [(5 * ONE, "vec/bm1")], state=st),
                         w.transfer("vec/bm1", [(ONE, "vec/erin")], state=st)],
         "the first transaction of an account whose key is a member of a multisig account", None)
    case(10, lambda st: [w.multisig("vec/erin", 1, ["vec/dave", "vec/em2"], state=st)],
         "a member that is the account key of an account that has used it", "key_in_use")
    # validators
    case(8, lambda st: [w.resign("vec/valnew/account", 0, state=st)], "a validator resigns temporarily", None)
    case(9, lambda st: [w.resign("vec/erin", 0, state=st)], "an account that is no validator resigns", "not_validator")
    case(10, lambda st: [w.resign("vec/valnew/account", 0, state=st)], "a temporary resignation again", "already_temporarily_resigned")
    case(10, lambda st: [w.resign("vec/valnew/account", 2, state=st)], "revoking a resignation too early", "revoke_too_early")
    case(9, lambda st: [w.resign("vec/valnew/account", 2, state=st)], "a revoke while active", "not_resigned")
    # the revoke delay (6 blocks here): the block is at height h, the resignation at height r; (h - 1) - r >= 6
    r = w.res_height
    case(r + 5, lambda st: [w.resign("vec/valnew/account", 2, state=st)], "a revoke at (h - 1) - r = 5, one block before the delay is over", "revoke_too_early")
    case(r + 6, lambda st: [w.resign("vec/valnew/account", 2, state=st)], "a revoke at (h - 1) - r = 6, the first block that may revoke", None)
    case(r + 7, lambda st: [w.resign("vec/valnew/account", 2, state=st)], "a revoke at (h - 1) - r = 7", None)
    case(10, lambda st: [w.resign("dev/val/0/account", 0, state=st)], "too few validators to leave", "too_few_validators")
    case(9, lambda st: [w.validator_update("dev/val/1/account", 2, "vec/c1c", state=st)], "a second consensus key update while one is pending", "update_pending")
    case(9, lambda st: [w.validator_update("dev/val/2/account", 3, "dev/val/2/node", state=st)], "a node key equal to the current one", "key_unchanged")
    case(9, lambda st: [w.validator_update("vec/erin", 3, "vec/n9", state=st)], "a key update by an account that is no validator", "not_validator")
    case(9, lambda st: [w.validator_update("dev/val/2/account", 2, "dev/val/0/consensus", state=st)], "a consensus key that is another validator's", "key_in_use")
    case(9, lambda st: [w.validator_update("dev/val/2/account", 2, "vec/c2b", state=st)], "a consensus key update", None)
    case(9, lambda st: [w.validator_update("dev/val/2/account", 3, "vec/n2b", state=st)], "a node key update", None)
    ck, nk = w.key("vec/vr2/consensus"), w.key("vec/vr2/node")
    case(3, lambda st: [w.mk("vec/erin", M.VALIDATOR_REGISTER, {"name": b"erinval", "consensus_key": ck, "node_key": nk},
                            pops=[(2, ck, "vec/vr2/consensus"), (3, nk, "vec/vr2/node")], state=st)],
         "an account registers as a validator", None)
    case(9, lambda st: [w.mk("vec/carol", M.VALIDATOR_REGISTER, {"name": b"carolval", "consensus_key": w.key("dev/val/0/consensus"),
                                                              "node_key": nk},
                            pops=[(2, w.key("dev/val/0/consensus"), "dev/val/0/consensus"), (3, nk, "vec/vr2/node")], state=st)],
         "a consensus key that a validator already holds", "key_in_use")
    case(9, lambda st: [w.mk("dev/val/0/account", M.VALIDATOR_REGISTER, {"name": b"again", "consensus_key": ck, "node_key": nk},
                            pops=[(2, ck, "vec/vr2/consensus"), (3, nk, "vec/vr2/node")], state=st)],
         "a validator registers again", "already_validator")
    case(9, lambda st: [w.mk("vec/dave", M.VALIDATOR_REGISTER, {"name": b"heldname", "consensus_key": ck, "node_key": nk},
                            pops=[(2, ck, "vec/vr2/consensus"), (3, nk, "vec/vr2/node")], state=st)],
         "a name given by an account that holds a name", "name_given_but_held")


def gen_I17(ctx: Ctx) -> None:
    w = ctx.worlds["tour"]

    def claim(at, claimant, name, holder, hn, expiry, note, expect, **kw):
        st = w.states[at - 1]
        apply_case(ctx, "I17", w, at, [w.name_claim(claimant, name, holder, hn, expiry, state=st, **kw)], note, expect)

    hn = w.states[3].accounts[w.addr["vec/alice"]].nonce  # alice's nonce after block 4
    claim(4, "vec/claim1", "alice", "vec/alice", hn, 1000, "a claim with a current authorization", None)
    claim(4, "vec/claim2", "alice", "vec/alice", hn + 1, 1000, "a holder nonce in the future", "stale_authorization")
    claim(4, "vec/claim3", "alice", "vec/alice", hn - 1, 1000, "a holder nonce in the past", "stale_authorization")
    claim(4, "vec/claim4", "alice", "vec/alice", hn, 5, "an expiry equal to the block height", "authorization_expired")
    claim(4, "vec/claim5", "alice", "vec/alice", hn, 6, "an expiry one above the block height", None)
    claim(4, "vec/claim6", "alice", "vec/alice", hn, 0, "an expiry of zero", "authorization_expired")
    claim(4, "vec/claim7", "alice", "vec/alice", hn, 2**32 - 1, "the largest expiry", None)
    claim(4, "vec/claim8", "erinname", "vec/alice", hn, 1000, "a name the holder does not hold", "not_holder")
    claim(4, "vec/claim9", "nonamehere", "vec/alice", hn, 1000, "a name nobody holds", "not_holder")
    claim(4, "dev/account/0", "alice", "vec/alice", hn, 1000, "a claimant that has transacted before", "claim_not_first")
    claim(4, "vec/claim10", "validatoraa", "dev/val/0/account", 1, 1000, "the name of a validator", "holder_was_validator")
    claim(8, "vec/claim11", "bobname", "vec/bob", w.states[7].accounts[w.addr["vec/bob"]].nonce, 1000,
          "a claim on a multisig holder, members 0 and 2 sign", None, auth_labels=["vec/bm1", "vec/bm3"], auth_members=[0, 2])
    claim(8, "vec/claim12", "bobname", "vec/bob", w.states[7].accounts[w.addr["vec/bob"]].nonce, 1000,
          "a claim on a multisig holder, all three members sign", None, auth_labels=["vec/bm1", "vec/bm2", "vec/bm3"], auth_members=[0, 1, 2])
    claim(8, "vec/claim13", "erinname", "vec/erin", w.states[7].accounts[w.addr["vec/erin"]].nonce, 1000,
          "a claim on a single-key holder after a transfer", None)
    for at in (5, 6, 7, 8, 9, 10):
        claim(at, "vec/claim%d" % (at + 1), "bobname", "vec/bob", w.states[at - 1].accounts[w.addr["vec/bob"]].nonce if at >= 7 else 0, 1000,
              "bobname claimed at height %d" % at, "not_holder" if at < 7 else None, auth_labels=["vec/bm1", "vec/bm2"], auth_members=[0, 1])
    for at in (5, 6, 7):
        claim(at, "dev/account/1", "erinname", "vec/erin", 0, 1000, "a claimant that has transacted, at height %d" % at,
              "claim_not_first")
    # two claims of the same name in one block
    st = w.states[3]
    c1 = w.name_claim("vec/claim14", "alice", "vec/alice", hn, 1000, state=st)
    c2 = w.name_claim("vec/claim15", "alice", "vec/alice", hn, 1000, state=st)
    apply_case(ctx, "I17", w, 4, [c1, c2], "two claims of one name in a block: the second finds the name moved", "not_holder")
    # a claim whose claimant is paid first in the block (the claimant must be a fresh account)
    st = w.states[3]
    pay = w.transfer("dev/account/0", [(ONE, "vec/claim16")], state=st)
    c3 = w.name_claim("vec/claim16", "alice", "vec/alice", hn, 1000, state=st)
    apply_case(ctx, "I17", w, 4, [pay, c3], "a claimant paid in the same block, then claiming", None)
    # the claim fee is the surcharge: a fee at the plain floor of a transfer is too low
    c4 = w.name_claim("vec/claim17", "alice", "vec/alice", hn, 1000, state=st, fee=1)
    apply_case(ctx, "I17", w, 4, [c4], "a claim with a fee below its floor", "fee_too_low")
    # a name held by an account whose nonce moved because of a claim cannot be claimed with the old nonce
    for k in range(3):
        claim(5, "vec/claimx%d" % k, "alice", "vec/dave", 1, 1000, "claim %d on the new holder (dave) of a name" % k, None if k == 0 else None)


def gen_I18(ctx: Ctx) -> None:
    w = ctx.worlds["tour"]

    def sd(at, sender, bp, days, payout, note, expect, **kw):
        st = w.states[at - 1]
        apply_case(ctx, "I18", w, at, [w.share_declare(sender, bp, days, payout, state=st, **kw)], note, expect)

    sd(3, "dev/val/0/account", 1000, 7, "dev/account/1", "10 % every 7 days", None)
    sd(3, "dev/val/1/account", 0, 1, "dev/account/1", "0 % every day", None)
    sd(3, "dev/val/2/account", 10000, 1, "dev/account/2", "100 % every day", None)
    sd(3, "dev/val/0/account", 1, 7, "dev/val/0/account", "1 basis point, paid to the validator itself", None)
    sd(3, "dev/val/0/account", 9999, 7, "dev/account/1", "9,999 basis points", None)
    sd(3, "vec/erin", 1000, 7, "dev/account/1", "an account that is no validator", "not_validator")
    sd(10, "vec/valnew/account", 500, 7, "dev/account/1", "a validator that resigned temporarily declares", None)
    sd(9, "dev/val/2/account", 1000, 7, "dev/account/1", "terms replaced by new terms", None)
    sd(3, "dev/val/0/account", 1000, 7, "dev/account/1", "terms with a fee below the floor", "fee_too_low", fee=1)
    st = w.states[2]
    t1 = w.share_declare("dev/val/0/account", 1000, 7, "dev/account/1", state=st)
    t2 = w.share_declare("dev/val/0/account", 2000, 1, "dev/account/2", state=st, nonce=t1.nonce + 1)
    apply_case(ctx, "I18", w, 3, [t1, t2], "two declarations in one block: the later replaces the earlier", None)
    t3 = w.share_declare("dev/val/0/account", 1000, 7, "dev/account/1", state=st, memo="iceroot:decl:v1 country=DE".encode())
    apply_case(ctx, "I18", w, 3, [t3], "terms with a declaration memo", None)
    sd(8, "vec/bob", 1000, 7, "dev/account/1", "a multisig account that is no validator", "not_validator", signers=[(0, "vec/bm1"), (1, "vec/bm2")])
    for i, bp in enumerate([0, 1, 2, 100, 5000, 9999, 10000, 333, 666, 7777, 2500, 1250]):
        sd(3 + i % 6, "dev/val/%d/account" % (i % 3), bp, 1 if i % 2 else 7, ["dev/account/0", "dev/account/1", "vec/alice"][i % 3],
           "%d basis points every %d day(s)" % (bp, 1 if i % 2 else 7), None)



# =====================================================================================================
# I10 genesis, I12 CSD-2
# =====================================================================================================

CEREMONY_CASES = [
    (27668, "iceroot-devnet", 1767225600, bytes(range(32))),
    (27668, "iceroot-devnet", 0, bytes(range(32))),
    (27668, "iceroot-devnet", 2**32 - 1, bytes(range(32))),
    (27668, "iceroot-devnet", 1767225600, bytes(32)),
    (27668, "iceroot-devnet", 1767225600, bytes([0xFF]) * 32),
    (17668, "iceroot-testnet", 1767225600, bytes(range(32))),
    (7668, "iceroot", 1767225600, bytes(range(32))),
    (0, "a", 0, bytes(32)),
    (2**64 - 1, "b" * 255, 2**32 - 1, bytes([0xFF]) * 32),
    (27668, "iceroot-devnet-2", 1767225600, bytes(range(32))),
    (27669, "iceroot-devnet", 1767225600, bytes(range(32))),
    (27668, "IceRoot-Devnet", 1767225600, bytes(range(32))),
    (27668, "iceroot-devnet", 1767225601, bytes(range(32))),
]


def mini_genesis(ctx: Ctx, tag: str, *, epoch: int = 1767225600, nonce: Optional[bytes] = None, defect: Optional[str] = None,
                 chain_id: int = 27668, network: str = "iceroot-devnet", filler: int = 0, name_in_genesis: Optional[str] = None):
    """A one-validator genesis over fixture keys, with an optional defect.  Returns the inputs and
    the model's verdict: (params, ceremony, [Tx], (state, block) or the refusal code)."""
    sg = ctx.signer
    nonce = nonce if nonce is not None else sha(("mini genesis/" + tag).encode())
    cer = M.ceremony_id(chain_id, network, epoch, nonce)
    sc = SigContext(chain_id, cer)
    cfg = Config(chain_id=chain_id, active_validators=1, revoke_delay=2, banned_roots=tuple(BANNED.load_list()))
    model = M.ChainModel(cfg, ctx.signer.verifier() if ctx.final else M.accept_all)
    accts = [address_of(sg.key("dev/account/%d" % i)) for i in range(3)]
    amounts = [34_000_000 * ONE, 33_000_000 * ONE, 33_000_000 * ONE]
    lines = dict(zip(accts, amounts))
    extra = {}
    for i in range(filler):
        a = M.sha256(b"filler %d" % i)
        extra[a] = 1
    lines[accts[0]] -= len(extra)
    lines.update(extra)
    ordered = sorted(lines.items())
    if defect == "supply_short":
        ordered = sorted([(a, m - (1 if a == accts[1] else 0)) for a, m in ordered])
    elif defect == "supply_over":
        ordered = sorted([(a, m + (1 if a == accts[1] else 0)) for a, m in ordered])
    elif defect == "not_increasing":
        ordered = list(reversed(ordered))
    elif defect == "zero_amount":
        ordered = sorted(ordered + [(M.sha256(b"zero"), 0)])
    txs: List[Tx] = []
    records = [ordered[i:i + 680] for i in range(0, len(ordered), 680)]
    if defect == "overlapping_records":
        records = [ordered[:2], ordered[1:]]
    issue = [Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": r}) for r in records]
    def validator_tx(i: int, name: bytes, fee: int = 0) -> Tx:
        labels = {"a": "dev/val/%d/account" % i, "c": "dev/val/%d/consensus" % i, "n": "dev/val/%d/node" % i}
        ak, ck, nk = sg.key(labels["a"]), sg.key(labels["c"]), sg.key(labels["n"])
        sender = address_of(ak)
        v = Tx(1, 2, 1, sender, fee, {"name": name, "consensus_key": ck, "node_key": nk}, witness=[Entry(0, ak)])
        v.body["consensus_proof"] = sg.sign(labels["c"], sc.pop_message(2, sender, 1, ck))
        v.body["node_proof"] = sg.sign(labels["n"], sc.pop_message(3, sender, 1, nk))
        v.witness = [Entry(0, ak, sg.sign(labels["a"], sc.tx_message(M.txid_of(M.encode_u(v, sc)))))]
        return v

    vtx = validator_tx(0, b"validatoraa", 1 if defect == "fee_nonzero" else 0)
    extras: List[Tx] = []
    if name_in_genesis:
        nk_acct = "dev/account/2"
        k2 = sg.key(nk_acct)
        s2 = address_of(k2)
        ntx = Tx(4, 0, 1, s2, 0, {"name": name_in_genesis.encode()}, witness=[Entry(0, k2)])
        ntx.witness = [Entry(0, k2, sg.sign(nk_acct, sc.tx_message(M.txid_of(M.encode_u(ntx, sc)))))]
        extras.append(ntx)
    if defect == "transfer_in_genesis":
        k0 = sg.key("dev/account/0")
        t = Tx(1, 6, 1, accts[0], 0, {"asset": ROOT, "lines": [(1, accts[1])]}, witness=[Entry(0, k0)])
        t.witness = [Entry(0, k0, sg.sign("dev/account/0", sc.tx_message(M.txid_of(M.encode_u(t, sc)))))]
        extras.append(t)
    if defect == "burn_in_genesis":
        k0 = sg.key("dev/account/0")
        t = Tx(2, 0, 1, accts[0], 0, {"asset": ROOT, "amount": 20_000_000_000_000_000}, witness=[Entry(0, k0)])
        t.witness = [Entry(0, k0, sg.sign("dev/account/0", sc.tx_message(M.txid_of(M.encode_u(t, sc)))))]
        extras.append(t)
    if defect == "order":
        late = Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": [(bytes([0xFE]) * 32, 1)]})
        txs = issue + [vtx, late]
    elif defect == "no_validator":
        txs = issue
    elif defect == "two_validators":
        txs = issue + [vtx, validator_tx(1, b"validatoraa"[:-1] + b"b")]
    elif defect in ("transfer_in_genesis", "burn_in_genesis"):
        txs = issue + [vtx] + extras
    else:
        txs = issue + extras + [vtx]
    params = {"chain_id": chain_id, "network_name": network, "epoch": epoch, "nonce": H(nonce), "active_validators": 1}
    try:
        st, blk = model.apply_genesis(txs, cer)
        verdict = (st, blk)
    except Refusal as e:
        verdict = e.code
    return params, cer, txs, verdict, sc, cfg


def gen_I10(ctx: Ctx) -> None:
    for chain_id, net, epoch, nonce in CEREMONY_CASES:
        pre = E.ceremony_preimage(chain_id, net, epoch, nonce)
        cid = E.ceremony_id(chain_id, net, epoch, nonce)
        assert cid == M.ceremony_id(chain_id, net, epoch, nonce)
        ctx.add("I10", "ceremony_id", {"chain_id": str(chain_id), "network_name": net, "epoch": epoch, "nonce": H(nonce)},
                {"preimage": H(pre), "ceremony_id": H(cid)}, "ceremony id of %s, epoch %d" % (net, epoch))
    for chain_id, net, epoch, nonce, why in [
            (27668, "", 0, bytes(32), "an empty network name"), (27668, "x" * 256, 0, bytes(32), "a network name of 256 bytes")]:
        ok, v = run_refusal(lambda: E.ceremony_id(chain_id, net, epoch, nonce))
        ctx.add("I10", "ceremony_id", {"chain_id": str(chain_id), "network_name": net, "epoch": epoch, "nonce": H(nonce)},
                {"refusal": v}, why)
    # the ceremony nonce as the genesis commands read it from their flag: 64 hexadecimal digits
    from . import genesis as G
    for nonce, why in [(bytes(range(32)), "a nonce of 32 bytes"), (bytes(31), "a nonce of 31 bytes"), (bytes(33), "a nonce of 33 bytes")]:
        ok, v = run_refusal(lambda: G.parse_nonce_text(H(nonce)))
        ctx.add("I10", "genesis_nonce_parse", {"nonce": H(nonce)}, {"nonce": H(v)} if ok else {"refusal": v}, why)
    # the genesis blocks of the named worlds, and small ones with inline transactions
    for name in ("tour", "devnet-53", "donations"):
        w = ctx.worlds[name]
        hdr = w.genesis.header
        ctx.add("I10", "genesis_build", {"genesis": name},
                {"ceremony_id": H(w.ceremony), "block_id": H(w.state.genesis_hash), "block_length": len(w.genesis_raw()),
                 "header": header_fields(hdr), "state": H(M.csd2(w.states[0]).height_digest),
                 "chain_digest": H(w.digest.history[0][2])}, "the %s genesis from the signed inputs" % name)
    variants = [
        ("plain", {}, "one validator, the three allocations"),
        ("epoch0", {"epoch": 0}, "epoch 0"),
        ("epochmax", {"epoch": 2**32 - 1}, "epoch 4294967295"),
        ("testnet", {"chain_id": 17668, "network": "iceroot-testnet"}, "another chain id and network name"),
        ("filler", {"filler": 700}, "an issuance of 703 lines in two records"),
        ("iceroot", {"name_in_genesis": "iceroot"}, "a name with a protected word, registered in the genesis block"),
        ("heartwood", {"name_in_genesis": "heartwood"}, "the other protected word in the genesis block"),
    ]
    for tag, kw, note in variants:
        params, cer, txs, verdict, sc, cfg = mini_genesis(ctx, tag, **kw)
        if isinstance(verdict, str):
            raise AssertionError("%s: %s" % (tag, verdict))
        st, blk = verdict
        raw = blk.encode(sc)
        ctx.add("I10", "genesis_build", {**params, "transactions": [H(M.encode_t(t, sc)) for t in txs]},
                {"ceremony_id": H(cer), "block": H(raw), "block_id": H(st.genesis_hash), "header": header_fields(blk.header),
                 "state": H(M.csd2(st).height_digest)}, note)
        ctx.add("I10", "genesis_header", {"ceremony_id": H(cer), "epoch": params["epoch"],
                                          "transactions": [H(M.encode_t(t, sc)) for t in txs]},
                {"header": H(blk.header.encode()), "block_id": H(st.genesis_hash)},
                note + ": the header's timestamp is 0 whatever the epoch")
    for defect, code in [("transfer_in_genesis", "genesis_type_not_allowed"), ("burn_in_genesis", "genesis_type_not_allowed"),
                         ("supply_short", "genesis_supply"), ("supply_over", "genesis_supply"), ("order", "genesis_order"),
                         ("no_validator", "genesis_validator_count"), ("two_validators", "genesis_validator_count"),
                         ("fee_nonzero", "genesis_fee"), ("not_increasing", "not_increasing"),
                         ("overlapping_records", "not_increasing"), ("zero_amount", "amount_zero"),
                         ("reserved_name", "name_reserved"), ("banned_name", "name_banned")]:
        kw = {"name_in_genesis": {"reserved_name": "admin", "banned_name": "a" + BANNED.load_list()[3] + "b"}[defect]} \
            if defect in ("reserved_name", "banned_name") else {}
        params, cer, txs, verdict, sc, cfg = mini_genesis(ctx, "defect-" + defect, defect=defect, **kw)
        if verdict != code:
            ctx.mismatches.append("genesis %s: expected %s, got %s" % (defect, code, verdict if isinstance(verdict, str) else "accepted"))
        ctx.add("I10", "genesis_refusal", {**params, "transactions": [H(M.encode_t(t, sc)) for t in txs]},
                {"refusal": verdict if isinstance(verdict, str) else None}, "genesis refused: " + defect.replace("_", " "))


def supply_view(st: M.State) -> dict:
    r = st.supply[ROOT]
    return {k: str(v) for k, v in sorted(r.items())}


def gen_I12(ctx: Ctx) -> None:
    plans = {"tour": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], "donations": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
             "devnet-53": [1, 2, 3, 4, 5, 10, 20, 30, 52, 53, 54, 55, 56]}
    for name, hs in plans.items():
        w = ctx.worlds[name]
        history = {h: (d, c) for h, d, c in w.digest.history}
        for n in hs:
            steps = []
            for h in range(1, n + 1):
                st = w.states[h - 1]
                steps.append({"height": h, "block_id": H(st.last_id), "csd2_height_digest": H(history[h][0]),
                              "csd2_chain_digest": H(history[h][1]), "supply": supply_view(st)})
            ctx.add("I12", "chain_replay", {"chain": name, "heights": n}, {"steps": steps},
                    "%s: genesis and %d block(s), the digests at every height" % (name, n - 1))
    g = ctx.worlds["gaps"]
    history = {h: (d, c) for h, d, c in g.digest.history}
    for n in range(2, 15):
        steps = []
        for h in range(1, n + 1):
            st = g.states[h - 1]
            steps.append({"height": h, "block_id": H(st.last_id), "csd2_height_digest": H(history[h][0]),
                          "csd2_chain_digest": H(history[h][1]), "supply": supply_view(st)})
        ctx.add("I12", "chain_replay", {"chain": "gaps", "heights": n}, {"steps": steps},
                "gaps: skipped slots, a producer twice in a round, odd rewards; the digests at every height")
    for h in range(1, 15):
        c = M.csd2(g.states[h - 1])
        ctx.add("I12", "csd2_sections", {"chain": "gaps", "height": h},
                {"sections": [{"name": n, "payload_length": len(p), "hash": H(hs)} for (n, p), hs in zip(c.sections, c.section_hashes)],
                 "height_digest": H(c.height_digest)}, "gaps at height %d" % h)
    # blocks judged against the state after two blocks (parent in slot 6)
    apply_case(ctx, "I13", g, 3, [], "a block in its parent's slot", "bad_slot", slot=6)
    apply_case(ctx, "I13", g, 3, [], "a block in a slot before its parent's", "bad_slot", slot=5)
    work = g.states[2].copy()
    g.model._ensure_round(work, 4)
    sched = g.model.scheduled(work, 10)
    other = next(a for a in work.round.seated if a != sched)
    apply_case(ctx, "I13", g, 3, [], "a block of a validator that is not scheduled for the slot", "wrong_producer", slot=10, producer=other)
    apply_case(ctx, "I13", g, 3, [], "a block after eight skipped slots, by the validator scheduled for it", None, slot=16)
    apply_case(ctx, "I13", g, 3, [], "a block in the very next slot", None, slot=7)
    apply_case(ctx, "I13", g, 1, [], "the first forged block, in slot 1: no missed slot", None, slot=1)
    apply_case(ctx, "I13", g, 1, [], "the first forged block, in slot 3: two missed slots", None, slot=3)
    apply_case(ctx, "I13", g, 1, [], "the first forged block, in slot 0: the genesis block's own slot", "bad_slot", slot=0)
    cases = [(53, 1), (3, 7), (2, 7), (53, 1054879), (1, 1), (1, 9), (2, 1), (2, 2), (3, 1), (3, 2), (3, 3), (4, 1), (5, 1), (10, 1),
             (20, 1), (20, 2), (53, 2), (53, 3), (53, 54), (53, 99), (53, 100000), (53, 1054878), (53, 1054880), (53, 4294967295)]
    for seats, rnd in cases:
        order, rej = R.forging_order_ref(seats, rnd)
        assert order == M.forging_order(seats, rnd), (seats, rnd)
        ctx.add("I12", "forging_order", {"seats": seats, "round": rnd}, {"order": order, "rejected_draws": rej},
                "%d seats, round %d%s" % (seats, rnd, "; one word of the stream is thrown away" if rej else ""))
    for name, rng in (("tour", range(1, 11)), ("donations", range(1, 13)), ("devnet-53", (1, 2, 3, 54, 56))):
        w = ctx.worlds[name]
        for h in rng:
            c = M.csd2(w.states[h - 1])
            ctx.add("I12", "csd2_sections", {"chain": name, "height": h},
                    {"sections": [{"name": n, "payload_length": len(p), "hash": H(hs)} for (n, p), hs in zip(c.sections, c.section_hashes)],
                     "height_digest": H(c.height_digest)}, "%s at height %d" % (name, h))



# =====================================================================================================
# I11, I15, I16, I19, I20
# =====================================================================================================


def attestation_body(validator: bytes, rnd: int, version: str) -> bytes:
    v = version.encode("ascii") if version.isascii() else b"\xff"
    if not 1 <= len(v) <= 32 or any(not 0x20 <= c <= 0x7E for c in v):
        raise Refusal("bad_attestation")
    return validator + M.u32(rnd) + M.u8(len(v)) + v


def gen_I11(ctx: Ctx) -> None:
    sg = ctx.signer
    d = ctx.worlds["devnet-53"]
    ghash = d.state.genesis_hash
    chain = 27668
    vals = [address_of(sg.key("dev/val/%d/account" % i)) for i in range(53)]
    spec_val, spec_ctx = bytes([0x61]) * 32, bytes.fromhex("bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e")
    cases = [(spec_val, 7, "0.4.2", spec_ctx), (vals[0], 1, "0.4.2", ghash), (vals[1], 2, "1", ghash), (vals[2], 0, "v" * 32, ghash),
             (vals[3], 2**32 - 1, "0.1.0-devnet.1", ghash), (vals[4], 54, "a b~", ghash), (vals[5], 3, "0.4.2", d.ceremony),
             (vals[6], 100, "x", ghash), (vals[7], 7, "0.4.2", ghash), (vals[8], 7, "0.4.3", ghash)]
    for v, r, ver, cx in cases:
        body = attestation_body(v, r, ver)
        digest = T.th(T.ATTESTATION, body)
        msg = T.sm(T.SIGN_ATTESTATION, chain, cx, digest)
        ctx.add("I11", "attestation_message",
                {"validator": H(v), "round": r, "version": ver, "chain_id": str(chain), "context": H(cx)},
                {"body": H(body), "digest": H(digest), "message": H(msg)}, "attestation of round %d, version %r" % (r, ver))
    for v, r, ver in [(vals[0], 1, ""), (vals[0], 1, "v" * 33), (vals[0], 1, "badé"), (vals[0], 1, "tab\there"),
                      (vals[0], 1, "nul\x00")]:
        ok, e = run_refusal(lambda: attestation_body(v, r, ver))
        ctx.add("I11", "attestation_message",
                {"validator": H(v), "round": r, "version": ver, "chain_id": str(chain), "context": H(ghash)},
                {"refusal": e}, "a version outside the limits")
    # signed objects, by the validator's consensus key
    for i, (rnd, ver) in enumerate([(1, "0.4.2"), (2, "0.4.2"), (3, "1"), (7, "0.4.2-rc.1"), (54, "devnet"), (55, "x" * 32),
                                    (1, "0.4.2"), (9, "0.4.2")]):
        vi = i + 10
        v = vals[vi]
        body = attestation_body(v, rnd, ver)
        msg = T.sm(T.SIGN_ATTESTATION, chain, ghash, T.th(T.ATTESTATION, body))
        label = "dev/val/%d/consensus" % vi
        sig = sg.sign(label, msg)
        obj = body + E.encode_witness([(0, None, sig)])
        assert len(obj) == len(body) + 3316
        ctx.add("I11", "attestation_object",
                {"validator": H(v), "round": rnd, "version": ver, "chain_id": str(chain), "context": H(ghash), "signer": label,
                 "public_key": H(sg.key(label)), "signature": H(sig)},
                {"object": H(obj), "length": len(obj), "signature_valid": True}, "round %d, %d-byte body" % (rnd, len(body)))
    # acceptance by a node: genuine signatures only; the outcome follows the round window, the registered keys and
    # the signer.  A record breaks at most one rule, so the reason does not depend on the order of the checks
    # (the specification does not fix an order).  The reasons are the ones the node's store tells apart:
    # outside_window (the node's round is neither the attestation's round nor the next), no_key (the name is no
    # registered validator, so no key can verify it) and bad_signature (a genuine signature by a key that is not
    # the validator's consensus key).  The store also names key_replaced (wire.md: a previous-round object signed
    # with a key replaced at the start of the current round); the node's chain view answers no key for such a
    # round, so that reason does not arise from the node's own view and no record carries it (see the README).
    st = d.states[55]  # the state after block 56 (round 2)
    cons = {a: v.consensus[0] for a, v in st.validators.items()}
    accept_cases = [
        ("dev/val/20/consensus", vals[20], 2, 2, None, "the node's round is the attestation's round"),
        ("dev/val/21/consensus", vals[21], 1, 2, None, "the previous round"),
        ("dev/val/22/consensus", vals[22], 2, 3, None, "the node is one round ahead"),
        ("dev/val/23/consensus", vals[23], 1, 3, "outside_window", "two rounds old"),
        ("dev/val/24/consensus", vals[24], 4, 2, "outside_window", "a round in the future"),
        ("vec/alice", vals[25], 2, 2, "bad_signature", "a key that is not the validator's consensus key"),
        ("dev/val/26/consensus", bytes([0x33]) * 32, 2, 2, "no_key", "a name that is no registered validator"),
        ("dev/val/27/node", vals[27], 2, 2, "bad_signature", "the node key signs, not the consensus key"),
    ]
    for label, v, rnd, node_round, reason, note in accept_cases:
        body = attestation_body(v, rnd, "0.4.2")
        msg = T.sm(T.SIGN_ATTESTATION, chain, ghash, T.th(T.ATTESTATION, body))
        sig = sg.sign(label, msg)
        obj = body + E.encode_witness([(0, None, sig)])
        kid = cons.get(v)
        if node_round not in (rnd, rnd + 1):
            expected = "outside_window"
        elif kid is None:
            expected = "no_key"
        elif key_id(sg.key(label)) != kid:
            expected = "bad_signature"
        else:
            expected = None
        if expected != reason:
            ctx.mismatches.append("attestation %s: expected %s, got %s" % (note, reason, expected))
        out = {"outcome": "counted"} if expected is None else {"outcome": "ignored", "reason": expected}
        ctx.add("I11", "attestation_accept",
                {"chain": d.name, "after_height": 56, "node_round": node_round, "object": H(obj)},
                out, note)


def gen_I15(ctx: Ctx) -> None:
    prefix = "tice"
    for c in ctx.cat:
        if c.height == 1 and c.tx.kind != M.GENESIS_ISSUE and c.tx.kind != M.VALIDATOR_REGISTER:
            continue
        tx = c.tx
        sub = R.to_submit(tx, prefix)
        t = c.t()
        tx2, raw = R.from_submit(sub, prefix)
        assert raw == t, c.name
        ctx.add("I15", "tx_to_json", {"t": H(t), "network_prefix": prefix}, {"json": sub}, c.name)
        ctx.add("I15", "tx_from_json", {"json": sub, "network_prefix": prefix}, {"t": H(t), "txid": H(M.txid_of(c.u()))}, c.name)
    base = tx_by_name(ctx, "TRANSFER, two")
    good = R.to_submit(base.tx, prefix)

    def bad(mutate, note):
        obj = copy.deepcopy(good)
        obj = mutate(obj)
        ok, v = run_refusal(lambda: R.from_submit(obj, prefix))
        assert not ok, note
        ctx.add("I15", "tx_from_json", {"json": obj, "network_prefix": prefix}, {"refusal": v}, note)

    def setf(path, value):
        def m(o):
            cur = o
            for k in path[:-1]:
                cur = cur[k]
            cur[path[-1]] = value
            return o
        return m

    def dele(path):
        def m(o):
            cur = o
            for k in path[:-1]:
                cur = cur[k]
            del cur[path[-1]]
            return o
        return m

    bad(lambda o: [o], "not an object")
    bad(lambda o: "text", "a string")
    bad(lambda o: {**o, "extra": 1}, "an unknown field")
    bad(dele(["fee"]), "a missing field")
    bad(dele(["witness"]), "a missing witness")
    bad(setf(["type_group"], "1"), "a type group as text")
    bad(setf(["type_group"], 2**32), "a type group above u32")
    bad(setf(["type"], -1), "a negative type")
    bad(setf(["type"], 9), "a type that is not registered")
    bad(setf(["type_name"], "BURN"), "a type name that is another operation's")
    bad(setf(["body", "extra"], 1), "an unknown body field")
    bad(dele(["body", "outputs"]), "a missing body field")
    bad(setf(["body", "outputs", 0, "amount"], "01"), "an amount with a leading zero")
    bad(setf(["body", "outputs", 0, "amount"], 5), "an amount as a number")
    bad(setf(["body", "outputs", 0, "amount"], "340282366920938463463374607431768211456"), "an amount above u128")
    bad(setf(["body", "outputs", 0, "amount"], "-1"), "a negative amount")
    bad(setf(["body", "asset_id"], "00" * 31), "an asset id of 31 bytes")
    bad(setf(["body", "asset_id"], "0G" + "00" * 31), "an asset id that is not hexadecimal")
    bad(setf(["body", "asset_id"], "A0" + "00" * 31), "an asset id in upper case")
    bad(setf(["body", "asset_id"], "0" * 63), "an asset id of odd length")
    bad(setf(["body", "asset_id"], "11" * 32), "an asset other than ROOT")
    bad(setf(["body", "outputs", 0, "recipient"], good["body"]["outputs"][0]["recipient"][:-1] + "q"), "a recipient with a changed checksum")
    bad(setf(["body", "outputs", 0, "recipient"], A.address_text(bytes(32), "ice")), "a recipient of another network")
    bad(setf(["nonce"], 2), "a nonce as a number")
    bad(setf(["nonce"], "18446744073709551616"), "a nonce above u64")
    bad(setf(["nonce"], "0"), "a nonce of zero")
    bad(setf(["fee"], "1.5"), "a fee with a fraction")
    bad(setf(["memo"], 5), "a memo that is not text")
    bad(setf(["memo"], "x" * 256), "a memo of 256 bytes")
    bad(setf(["memo"], "é" * 128), "a memo of 256 bytes in two-byte characters")
    bad(setf(["sender"], "tice1xx"), "a sender that is not an address")
    bad(setf(["format"], 2), "a format that is not listed")
    bad(setf(["format"], 256), "a format above u8")
    bad(setf(["id"], "00" * 32), "an id that differs from the transaction's")
    bad(setf(["id"], "00" * 31), "an id of 31 bytes")
    bad(setf(["witness", 0, "member"], 256), "a member above u8")
    # an id that matches is accepted
    ok_obj = copy.deepcopy(good)
    ok_obj["id"] = H(M.txid_of(base.u()))
    tx2, raw = R.from_submit(ok_obj, prefix)
    ctx.add("I15", "tx_from_json", {"json": ok_obj, "network_prefix": prefix}, {"t": H(raw), "txid": H(M.txid_of(base.u()))},
            "an id that matches")
    up = copy.deepcopy(good)
    up["sender"] = up["sender"].upper()
    tx2, raw = R.from_submit(up, prefix)
    ctx.add("I15", "tx_from_json", {"json": up, "network_prefix": prefix}, {"t": H(raw), "txid": H(M.txid_of(base.u()))},
            "a sender in upper case is read as lower case")
    # resignation kinds and rotation targets as words
    res = tx_by_name(ctx, "VALIDATOR_RESIGN")
    rg = R.to_submit(res.tx, prefix)
    kinds = {"temporary": 0, "permanent": 1, "revoke": 2}
    for word in ("temporary", "permanent", "revoke", "pause", "Temporary", ""):
        o = copy.deepcopy(rg)
        if word in kinds:
            # the transaction of that kind, signed again by the validator's own key
            o = R.to_submit(variant(ctx, res, lambda tx, k=kinds[word]: tx.body.update(kind=k), ["vec/valnew/account"]).tx, prefix)
        else:
            o["body"]["kind"] = word
        ok, v = run_refusal(lambda: R.from_submit(o, prefix))
        ctx.add("I15", "tx_from_json", {"json": o, "network_prefix": prefix},
                {"t": H(v[1]), "txid": H(M.txid_of(M.encode_u(v[0], None)))} if ok else {"refusal": v},
                "resignation kind %r" % word)


def gen_I16(ctx: Ctx) -> None:
    A1, A2, A3 = bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32

    def load(entries, note):
        cfg = Config(donations=[(a, bp) for a, bp in entries])
        ok, v = run_refusal(lambda: cfg.validate())
        ctx.add("I16", "donations_load", {"donations": [{"address": H(a), "basis_points": bp} for a, bp in entries]},
                {"accepted": True} if ok else {"refusal": v}, note)

    def milestones(entries, note):
        ok, v = run_refusal(lambda: CF.parse_milestones(json.dumps({"milestones": entries}), "tice"))
        ctx.add("I16", "milestones_load", {"milestones": entries}, {"accepted": True} if ok else {"refusal": v}, note)

    base = {"height": 1, "dynamicFees.minFee": str(2 ** 40), "dynamicFees.addonBytes": {"timeLockTransfer": 2 ** 40}}
    milestones([base], "a base rate and a time-lock surcharge, time locks off")
    milestones([base, {"height": 5, "seedbed.timeLocks": True, "timeLocks.maxEntries": 4}],
               "a later entry switches time locks on with four entries: inside the bound")
    milestones([base, {"height": 5, "seedbed.timeLocks": True, "timeLocks.maxEntries": 2 ** 63}],
               "a later entry that names only the time-lock keys overflows the fee floor")
    milestones([base, {"height": 5, "seedbed.timeLocks": True, "timeLocks.maxEntries": 2 ** 63,
                       "dynamicFees.minFee": str(2 ** 40)}],
               "the same entry with the base rate restated overflows the fee floor")
    milestones([{"height": 1, "dynamicFees.minFee": "1"}], "a base rate of 1")
    milestones([{"height": 1, "dynamicFees.minFee": "0"}], "a base rate of 0")
    milestones([{"height": 1, "dynamicFees.minFee": "1"}, {"height": 2, "dynamicFees.minFee": "0"}],
               "a later entry sets the base rate to 0")

    def network(epoch, note, **keys):
        doc = {"name": "iceroot-devnet", "chainId": 27668, "hrp": "tice", "genesisHash": None, "epoch": epoch,
               "token": {"symbol": "ROOT", "decimals": 18}, "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}
        doc.update(keys)
        if epoch is None:
            del doc["epoch"]
        ok, v = run_refusal(lambda: CF.parse_network(json.dumps(doc)))
        out = {"accepted": True, "epoch_seconds": CF.epoch_seconds(doc["epoch"])} if ok else {"refusal": v}
        ctx.add("I16", "network_load", {"network": doc}, out, note)

    # the epoch is a UTC calendar time from 1970-01-01T00:00:00Z to 2106-02-07T06:28:15Z (2^32 - 1): a count of
    # seconds above 32 bits is bad_value here, where the ceremony id holds the epoch as a u32
    network("2026-01-01T00:00:00Z", "the development epoch")
    network("1970-01-01T00:00:00Z", "the first epoch, 0 seconds")
    network("2106-02-07T06:28:15Z", "the last epoch, 4294967295 seconds")
    network("2106-02-07T06:28:16Z", "an epoch of 2^32 seconds: above 32 bits")
    network("2106-02-07T06:28:17Z", "an epoch of 2^32 + 1 seconds")
    network("2200-01-01T00:00:00Z", "an epoch far above 32 bits")
    network("1969-12-31T23:59:59Z", "an epoch before 1970")
    network("2024-02-29T12:00:00Z", "a leap day")
    network("2026-02-29T12:00:00Z", "a 29th of February in a year that has none")
    network("2026-01-01T00:00:60Z", "second 60: no leap second")
    network("2026-01-01T00:00:00+00:00", "an offset form")
    network("2026-1-1T00:00:00Z", "digits missing from the date")
    network(1767225600, "an integer epoch")
    network(None, "no epoch")

    load([], "no donations")
    load([(A1, 500)], "one donation")
    load([(A1, 500), (A2, 500)], "two donations in ascending order")
    load([(A2, 500), (A1, 500)], "two donations in descending order")
    load([(A1, 500), (A1, 500)], "one address twice")
    load([(A1, 5000), (A2, 5000)], "basis points that sum to 10,000")
    load([(A1, 5000), (A2, 5001)], "basis points that sum above 10,000")
    load([(A1, 10000)], "one donation of 10,000")
    load([(A1, 10001)], "one donation above 10,000")
    load([(A1, 0), (A2, 0)], "donations of zero basis points")
    load([(A1, 1), (A2, 2), (A3, 3)], "three small donations")
    load([(A3, 1), (A2, 2), (A1, 3)], "three donations in descending order")
    load([(A1, 100), (A3, 100), (A2, 100)], "three donations, the last two swapped")
    load([(M.sha256(bytes([i % 256, i // 256])), 1) for i in range(256)], "256 donations (the list is unsorted)")
    load(sorted((M.sha256(bytes([i % 256, i // 256])), 1) for i in range(255)), "255 donations in ascending order")
    load(sorted((M.sha256(bytes([i % 256, i // 256])), 1) for i in range(256)), "256 donations in ascending order")
    load(sorted((M.sha256(bytes([i % 256, i // 256])), 1) for i in range(257)), "257 donations in ascending order")
    load([(bytes(32), 100), (bytes([0xFF]) * 32, 100)], "the lowest and the highest address")
    for k in (2, 5, 20, 100):
        load(sorted((M.sha256(b"d%d" % i), 10000 // k) for i in range(k)), "%d donations that sum to about 10,000" % k)
    load([(A1, 5000), (A2, 5000), (A3, 1)], "three donations that sum to 10,001")
    good_h = tour_header_raw(ctx)
    for kind, version, listed in [("header", 1, [1]), ("header", 0, [1]), ("header", 2, [1]), ("header", 2, [1, 2]), ("header", 255, [1]),
                                  ("tx_format", 1, [1]), ("tx_format", 0, [1]), ("tx_format", 2, [1]), ("tx_format", 2, [1, 2]),
                                  ("tx_format", 255, [1])]:
        ok = version in listed
        if kind == "header":
            code = None if ok else "header_version_unlisted"
        else:
            code = None if ok else "format_unlisted"
        ctx.add("I16", "version_listed", {"kind": kind, "version": version, "listed": listed},
                {"accepted": True} if ok else {"refusal": code}, "%s version %d against %s" % (kind, version, listed))


def tour_header_raw(ctx: Ctx) -> bytes:
    return ctx.worlds["tour"].blocks[1].header.encode()


def gen_I19(ctx: Ctx) -> None:
    memos = [
        "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE", "iceroot:decl:v1 country=DE",
        "iceroot:decl:v1", "iceroot:decl:v1 country=de", "iceroot:decl:v1 operator=A operator=B",
        "iceroot:decl:v1 operator=A,B", "iceroot:decl:v1 operator=%C2%A0x", "iceroot:decl:v1 operator=%0A",
        "iceroot:decl:v1 operator=%E2%80%AE", "iceroot:decl:v2 operator=A",
        "iceroot:decl:v1 host=a.example.org", "iceroot:decl:v1 operator=%e2%82%ac", "iceroot:decl:v1 operator=%E2%82%AC",
        "iceroot:decl:v1  operator=A", "iceroot:decl:v1 operator=", "iceroot:decl:v1 operator=A ", "iceroot:decl:v1 operator",
        "iceroot:decl:v1 name=A", "iceroot:decl:v1 country=DEU", "iceroot:decl:v1 country=D", "iceroot:decl:v1 country=D1",
        "iceroot:decl:v1 operator=%", "iceroot:decl:v1 operator=%2", "iceroot:decl:v1 operator=%GG", "iceroot:decl:v1 operator=%C3",
        "iceroot:decl:v1 operator=" + "a" * 64, "iceroot:decl:v1 operator=" + "a" * 65, "iceroot:decl:v1 operator=" + "%C3%A9" * 32,
        "iceroot:decl:v1 operator=" + "%C3%A9" * 33, "ICEROOT:DECL:V1 country=DE", "iceroot:decl:v1 Operator=A",
        "iceroot:decl:v1 operator=A+B", "iceroot:decl:v1 operator=A%20B host=C%20D country=FR", "iceroot:decl:v1 host=H operator=O country=US",
        "iceroot:decl:v1 operator=%E2%80%8B", "iceroot:decl:v1 operator=%E3%80%80", "iceroot:decl:v1 operator=%09",
        "iceroot:decl:v1 operator=a~b_c.d-e", "", "hello", "iceroot:decl:v1 country=DE country=DE",
        "iceroot:decl:v1 operator=%20", "iceroot:decl:v1 operator=%20x", "iceroot:decl:v1 operator=x%20",
        "iceroot:decl:v1 operator=%20%20", "iceroot:decl:v1 operator=x%20y", "iceroot:decl:v1 operator=A host=B",
        "iceroot:decl:v1 operator=A country=DE", "iceroot:decl:v1 host=B country=DE", "iceroot:decl:v1 country=DE host=B", "iceroot:decl:v1 operator=%E2%80%A8", "iceroot:decl:v1 operator=%E2%80%A9",
    ]
    for m in memos:
        v = R.memo_verdict(m)
        ctx.add("I19", "declaration_memo", {"memo": m}, v, "memo of %d bytes" % len(m))
    rel = [
        (1905000, 30, [[0, 1905000]], [[8, 296, 6000]], [[420000, 4240, 3]]),
        (1905000, 30, [[1500000, 1905000]], [[8, 296, 6000]], [[420000, 4240, 3]]),
        (1905000, 30, [[0, 1905000]], [], []),
        (1905000, 30, [[0, 1905000]], [[8, 296, 0]], [[420000, 4240, 0]]),
        (1905000, 30, [[0, 604799]], [[8, 296, 100]], []),
        (1905000, 30, [[0, 604800]], [[8, 296, 100]], []),
        (10_000_000, 30, [[0, 10_000_000]], [[7_500_000, 100, 4000]], [[7_500_050, 100, 2], [9_900_000, 8, 100]]),
        (10_000_000, 90, [[0, 5_000_000], [6_000_000, 10_000_000]], [[1000, 1000, 9000]], [[2000, 100000, 10]]),
        (10_000_000, 365, [[0, 10_000_000]], [[0, 1, 5]], [[0, 1, 5]]),
        (31_536_000, 365, [[0, 31_536_000]], [[0, 8, 3_942_000]], [[100, 8, 1]]),
        (31_536_000, 30, [[28_944_000, 31_536_000]], [[28_944_000, 8, 324_000]], [[29_000_000, 8, 1000]]),
        (3_000_000, 7, [[0, 3_000_000]], [[2_395_200, 8, 75_000]], []),
        (3_000_000, 7, [[2_395_200, 3_000_000]], [[2_395_200, 8, 75_000]], []),
        (3_000_000, 90, [[0, 3_000_000]], [[0, 8, 100], [8000, 8, 100]], [[1, 8, 2]]),
        (1_000_000, 30, [[0, 100], [200, 300], [999_000, 1_000_000]], [], []),
        # the window is closed at both ends: a block at the first and at the last second of [as_of - 7 days, as_of]
        (2_000_000, 7, [[0, 2_000_000]], [[1_395_200, 8, 75_601]], []),
        (2_000_000, 7, [[0, 2_000_000]], [[1_395_200, 8, 75_600]], [[2_000_000, 8, 1]]),
        (2_000_000, 7, [[0, 2_000_000]], [[1_395_192, 8, 75_601]], []),
        # the portal's three windows over one history: 100 days in, seated from day 40, outages before the 30-day window
        (8_640_000, 30, [[3_456_000, 8_640_000]], [[3_456_008, 288, 17_000]], [[4_000_000, 4_320, 7]]),
        (8_640_000, 90, [[3_456_000, 8_640_000]], [[3_456_008, 288, 17_000]], [[4_000_000, 4_320, 7]]),
        (8_640_000, 365, [[3_456_000, 8_640_000]], [[3_456_008, 288, 17_000]], [[4_000_000, 4_320, 7]]),
        # exactly seven days seated, and one second less, under the longest window
        (31_536_000, 365, [[30_931_200, 31_536_000]], [[30_931_200, 8, 100]], []),
        (31_536_000, 365, [[30_931_201, 31_536_000]], [[30_931_201, 8, 100]], []),
        # a seat period that straddles the start of the window, one that runs past the as-of time, two that touch
        (10_000_000, 30, [[0, 5_000_000], [7_400_000, 10_000_000]], [[7_400_000, 8, 1000]], [[7_500_000, 8, 2]]),
        (5_000_000, 30, [[0, 9_000_000]], [[8, 296, 100]], [[300_000, 296, 4]]),
        (3_000_000, 30, [[0, 1_000_000], [1_000_000, 2_000_000], [2_000_000, 2_500_000]], [[8, 296, 10]], []),
        # a long seated history with no slot inside the window
        (8_640_000, 90, [[0, 8_640_000]], [], []),
        (8_640_000, 30, [[0, 8_640_000]], [[8, 296, 100]], []),
    ]
    for t, l, seated, prod, miss in rel:
        out = R.reliability(t, l, seated, prod, miss)
        ctx.add("I19", "reliability", {"as_of_seconds": t, "window_days": l, "seated": seated, "produced": prod, "missed": miss},
                out, "window of %d days ending at %d" % (l, t))
    for decl, days in [(100000, 1), (264200, 7), (0, 1), (0, 7), (86400, 1), (86399, 1), (86401, 1), (604800, 7), (604799, 7),
                       (5_000_000, 1), (5_000_000, 7), (1, 7)]:
        ctx.add("I19", "terms_effective", {"declared_seconds": decl, "interval_days": days},
                {"effective_seconds": R.terms_effective(decl, days)}, "declared at %d, %d-day interval" % (decl, days))


def gen_I20(ctx: Ctx) -> None:
    for name in ("tour", "donations", "devnet-53"):
        w = ctx.worlds[name]
        results = {}
        # replay to collect the block results (donations, payout) of each block
        st = w.states[0]
        for i in range(1, len(w.blocks)):
            blk = w.blocks[i]
            st2, res = w.model.apply_block(st, blk)
            results[i] = res
            st = st2
        picks = range(0, len(w.blocks)) if name != "devnet-53" else [0, 1, 2, 3, 4, 5, 10, 20, 30, 40, 52, 53, 54, 55]
        for i in picks:
            blk = w.blocks[i]
            sc = SigContext(w.chain_id, w.ceremony if i == 0 else w.states[0].genesis_hash)
            txs = []
            for t in blk.txs:
                txid = M.txid_of(M.encode_u(t, sc))
                if t.kind == M.GENESIS_ISSUE:
                    txs.append({"txid": txid, "kind": "GENESIS_ISSUE", "sender": t.sender, "outputs": list(t.body["lines"]), "asset": ROOT})
                elif t.kind == M.TRANSFER:
                    txs.append({"txid": txid, "kind": "TRANSFER", "sender": t.sender,
                                "outputs": [(r, a) for a, r in t.body["lines"]], "asset": ROOT})
                else:
                    txs.append({"txid": txid, "kind": M.TYPE_NAMES[t.kind], "sender": t.sender, "outputs": [], "asset": ROOT})
            if i == 0:
                dons, producer, payout = [], ZERO32, 0
            else:
                r = results[i]
                dons, producer, payout = r.donations, blk.header.producer, r.forger_payout
            rows = R.received_rows(blk.header.height, blk.header.timestamp, txs, dons, producer, payout)
            inp = {"height": blk.header.height, "timestamp": blk.header.timestamp,
                   "transactions": [{"txid": H(t["txid"]), "kind": t["kind"], "sender": H(t["sender"]),
                                     "outputs": [{"recipient": H(r_), "amount": str(a)} for r_, a in t["outputs"]],
                                     "asset_id": H(t["asset"])} for t in txs],
                   "donations": [{"address": H(a), "amount": str(m)} for a, m in dons], "producer": H(producer),
                   "forger_payout": str(payout)}
            ctx.add("I20", "received_rows", inp, {"rows": rows}, "%s, block %d: %d row(s)" % (name, i + 1, len(rows)))
    # a transfer to oneself and a transfer with the same recipient twice
    sender, rec = bytes([1]) * 32, bytes([2]) * 32
    txs = [{"txid": bytes([9]) * 32, "kind": "TRANSFER", "sender": sender, "outputs": [(sender, 5), (rec, 6), (rec, 7)], "asset": ROOT},
           {"txid": bytes([8]) * 32, "kind": "BURN", "sender": sender, "outputs": [], "asset": ROOT}]
    rows = R.received_rows(9, 72, txs, [(bytes([4]) * 32, 3), (bytes([3]) * 32, 3)], bytes([5]) * 32, 100)
    inp = {"height": 9, "timestamp": 72,
           "transactions": [{"txid": H(t["txid"]), "kind": t["kind"], "sender": H(t["sender"]),
                             "outputs": [{"recipient": H(r_), "amount": str(a)} for r_, a in t["outputs"]], "asset_id": H(t["asset"])} for t in txs],
           "donations": [{"address": H(bytes([4]) * 32), "amount": "3"}, {"address": H(bytes([3]) * 32), "amount": "3"}],
           "producer": H(bytes([5]) * 32), "forger_payout": "100"}
    ctx.add("I20", "received_rows", inp, {"rows": rows}, "a transfer to oneself, the same recipient twice, a burn, two donations")


# =====================================================================================================
# driver
# =====================================================================================================

GENERATORS = []

CLASS_TITLES = {
    "I01": "addresses and Bech32m text", "I02": "transaction encoding and ids", "I03": "witnesses and signing messages",
    "I04": "headers, block ids, roots and version refusals", "I05": "economic-results hashes", "I06": "Merkle roots and proofs",
    "I07": "name rules", "I08": "vote rules", "I09": "fee floors", "I10": "genesis blocks from inputs",
    "I11": "attestations", "I12": "CSD-2 over chains", "I13": "decode and static refusals", "I14": "ROOT's asset id and amount text",
    "I15": "JSON forms of transactions", "I16": "configuration schema refusals", "I17": "name-transfer authorizations",
    "I18": "SHARE_DECLARE", "I19": "declaration memos and measurement", "I20": "the received table",
}


def generate_all(ctx: Ctx) -> None:
    build_worlds(ctx)
    finish_catalogue(ctx)
    for fn in (gen_I01, gen_I02, gen_I03, gen_I04, gen_I13, gen_I13_stateful, gen_I14, gen_I09, gen_I05, gen_I06, gen_I07,
               gen_I08, gen_I17, gen_I18, gen_I10, gen_I12, gen_I11, gen_I15, gen_I16, gen_I19, gen_I20):
        fn(ctx)
    add_files(ctx)


def add_files(ctx: Ctx) -> None:
    """The genesis files, the chains and the genesis-devnet-signatures fixture."""
    for name, w in sorted(ctx.worlds.items()):
        rec = w.genesis_record()
        ctx.files["genesis/%s.json" % name] = (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode("ascii")
        blocks = [H(w.block_raw(b)) for b in w.blocks[1:]]
        chain = {"chain": name, "genesis": "genesis/%s.json" % name, "blocks": blocks,
                 "note": "blocks 2 to %d, each with its real block witness" % len(w.blocks)}
        ctx.files["chains/%s.json" % name] = (json.dumps(chain, indent=1, sort_keys=True) + "\n").encode("ascii")
    ctx.files["genesis-devnet-signatures.json"] = (json.dumps(devnet_signature_fixture(ctx), indent=1, sort_keys=True) + "\n").encode("ascii")


def devnet_signature_fixture(ctx: Ctx) -> dict:
    """Every signature of the development genesis in the layout idref.genesis reads: for each of the 53
    registrations the account key, the two keys, the two proofs and the witness signature."""
    w = ctx.worlds["devnet-53"]
    accounts = []
    for i, (label, amount) in enumerate(zip(("team-placeholder-1", "genesis-1", "genesis-2"), (34_000_000 * ONE, 33_000_000 * ONE, 33_000_000 * ONE))):
        key = ctx.signer.key("dev/account/%d" % i)
        accounts.append({"index": i, "label": label, "publicKey": H(key), "address": H(address_of(key)), "amount": str(amount)})
    vals = []
    for i, tx in enumerate(w.txs[1:]):
        b = tx.body
        vals.append({"index": i, "name": b["name"].decode("ascii"), "accountKey": H(tx.witness[0].key),
                     "consensusKey": H(b["consensus_key"]), "nodeKey": H(b["node_key"]),
                     "txSignature": H(tx.witness[0].sig), "consensusProof": H(b["consensus_proof"]), "nodeProof": H(b["node_proof"])})
    return {"format": "idref-genesis-signatures/1", "status": "layout agreed by the vector generator; not consensus",
            "standin": False, "ceremonyId": H(w.ceremony), "ceremonyNonce": H(w.nonce), "chainId": w.chain_id,
            "networkName": w.network_name, "epoch": w.epoch, "accounts": accounts, "validators": vals,
            "signatureCount": 3 * len(vals)}


def readme() -> str:
    from .vectors import OPS, MINIMUM, FORMAT
    lines = [
        "# Specification vectors (heartwood-vectors/2)", "",
        "Generated by `tools/idref` (`python3 -m idref.vectors generate`); do not edit by hand. `manifest.json` carries the",
        "SHA-256 of every file and the table that maps each (class, operation) to its production subject, delivery",
        "milestone and mandatory gate.", "",
        "## Files", "",
        '- `I01.jsonl` to `I20.jsonl`: one JSON object per line. The first line is `{"meta": {...}}`; every other line is',
        '  `{"class", "op", "input", "output", "note"}`. Bytes are lowercase hexadecimal, 64-bit and 128-bit integers are',
        "  decimal strings, small numbers are JSON numbers.",
        "- `genesis/<chain>.json`: the genesis block of a chain that scenario records name, with its milestone values.",
        "- `chains/<chain>.json`: the blocks 2 and up of that chain, each with its real block witness.",
        "- `genesis-devnet-signatures.json`: every signature of the development genesis (53 registrations, three signatures each).",
        "- `fixtures/signatures.json`: every public key and signature the vectors use, made by `tools/sign-fixtures` (deterministic",
        "  ML-DSA-65, empty context) and accepted by both verifiers (`sign-fixtures verify`). `fixtures/sign-requests.json` is its input.",
        "", "## Rules", "",
        "- Every class has at least %d records." % MINIMUM,
        "- A record with `refusal` in its output names the first refusal of the specification. A record with `accepted` is a case the rules accept.",
        "- A scenario record (`block_apply`, `chain_replay`, `csd2_sections`, `vote_weights`, `attestation_accept`) names a chain: apply",
        "  `genesis/<chain>.json` and then the first `after_height - 1` blocks of `chains/<chain>.json`, then judge the record's block.",
        "- Every signature in a vector is a real ML-DSA-65 signature over the exact message the rules ask for. No vector holds an altered,",
        "  truncated or missing signature, and none holds a crafted handshake or frame: those cases are kept on a separate list for a maintainer's run.",
        "- Provisional statements of the specification (`PROVISIONAL (...)`) are written as the recommendation; the keys are listed in",
        "  `manifest.json` under `status.provisional`, and each row of `operations` names the keys its records depend on.",
        "- A row of `operations` may carry `judged_in`, the path of the test that judges the operation's records when the difftest",
        "  subject table does not run them. The file exists in the repository; the test of the manifest checks it. Only four",
        "  operations may carry it (the three of I19 and `received_rows`). The `id-vec` runner counts such records as judged in the",
        "  named test only when that test runs and passes in the same invocation and judged as many records as the row counts;",
        "  they are reported apart from the passes. A named test that runs and fails, or does not finish in 2400 s, makes its records",
        "  failures (the report says FAILED or TIMED OUT, and the command exits 1 without `--strict`); a test that does not run at all",
        "  (it does not build, no test runs) leaves the records not implemented (NOT RUN).",
        "- The vectors need Python with Unicode 15.0 or 15.1 (the declaration memo categories); `make-vectors.sh` refuses another.",
        "- The BIP-350 test strings of I01 are those of BIP-350 (BSD-2-Clause, Pieter Wuille).", "", "## Operations", "",
        "| Class | Operation | Subject | Milestone | Gate | Shape |", "|---|---|---|---|---|---|"]
    for (cls, name), o in sorted(OPS.items()):
        lines.append("| %s | `%s` | %s | %s | %s | %s |" % (cls, name, o.subject, o.milestone, o.gate, (o.doc + (" Judged in `%s`." % o.judged_in if o.judged_in else "")).replace("|", "/")))
    lines += ["", "## Classes", ""]
    for cls, title in sorted(CLASS_TITLES.items()):
        lines.append("- %s: %s" % (cls, title))
    return "\n".join(lines) + "\n"


def cross_checks(ctx: Ctx, disk: Dict[str, bytes]) -> List[str]:
    """Checks that read the files as written: the genesis rebuilt from the fixture by idref.genesis equals
    the genesis file, and every signature of the devnet fixture is in the signature fixture."""
    from . import genesis as G
    problems: List[str] = []
    fix = json.loads(disk["genesis-devnet-signatures.json"])
    nonce = bytes.fromhex(fix["ceremonyNonce"])
    res = G.rebuild(G.inputs_from_fixture(fix, nonce, epoch=fix["epoch"]))
    gen = json.loads(disk["genesis/devnet-53.json"])
    if H(res.raw) != gen["block"]:
        problems.append("idref.genesis rebuilds a different devnet genesis block")
    if H(res.block_id) != gen["genesis_hash"]:
        problems.append("idref.genesis rebuilds a different devnet genesis hash")
    sg = ctx.signer
    ids = set(sg.by_signature)
    for v in fix["validators"]:
        for field_ in ("txSignature", "consensusProof", "nodeProof"):
            sig = bytes.fromhex(v[field_])
            if not any(sig == s for (_m, s) in ids):
                problems.append("%s of %s is not in the signature fixture" % (field_, v["name"]))
                break
    return problems
