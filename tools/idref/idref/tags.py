"""Tag registry and tagged hashing (docs/spec/README.md).

TH(tag, x) = SHA-256( u8(len(tag)) || tag || x )
SM(tag, d) = u8(len(tag)) || tag || u64 chain_id || [32] context || [32] d

Written from docs/spec only.
"""

import hashlib

MAX_TAG_LEN = 64

# Hash tags (README.md, "The tag registry").
ADDRESS = "heartwood/address/v1"
KEY_ID = "heartwood/key-id/v1"
NODE_ID = "heartwood/node-id/v1"
TX_ID = "heartwood/tx-id/v1"
WITNESS_LEAF = "heartwood/witness-leaf/v1"
MERKLE_LEAF = "heartwood/merkle/leaf/v1"
MERKLE_NODE = "heartwood/merkle/node/v1"
BLOCK_ID = "heartwood/block-id/v1"
ECONOMICS = "heartwood/economics/v1"
POP_BODY = "heartwood/pop-body/v1"
NAME_TRANSFER = "heartwood/name-transfer/v1"
ATTESTATION = "heartwood/attestation/v1"
GENESIS_CEREMONY = "heartwood/genesis-ceremony/v1"
CSD2_SECTION = "heartwood/csd2/section/v1"
CSD2_HEIGHT = "heartwood/csd2/height/v1"
CSD2_CHAIN = "heartwood/csd2/chain/v1"
VALIDATOR_SET = "heartwood/validator-set/v1"
FINALITY_TALLY = "heartwood/finality-tally/v1"
FINALITY_RULES = "heartwood/finality-rules/v1"
EVIDENCE = "heartwood/evidence/v1"
RECOVERY = "heartwood/recovery/v1"
MILESTONE_ENTRY = "heartwood/milestone-entry"

HASH_TAGS = (
    ADDRESS, KEY_ID, NODE_ID, TX_ID, WITNESS_LEAF, MERKLE_LEAF, MERKLE_NODE,
    BLOCK_ID, ECONOMICS, POP_BODY, NAME_TRANSFER, ATTESTATION,
    GENESIS_CEREMONY, CSD2_SECTION, CSD2_HEIGHT, CSD2_CHAIN, VALIDATOR_SET, FINALITY_TALLY,
    FINALITY_RULES, EVIDENCE, MILESTONE_ENTRY,
    RECOVERY,
)

# Signing tags (used with SM).
SIGN_TX = "heartwood/sign/tx/v1"
SIGN_BLOCK = "heartwood/sign/block/v1"
SIGN_POP = "heartwood/sign/pop/v1"
SIGN_MESSAGE = "heartwood/sign/message/v1"
SIGN_ATTESTATION = "heartwood/sign/attestation/v1"
SIGN_NAME_TRANSFER = "heartwood/sign/name-transfer/v1"

SIGNING_TAGS = (
    SIGN_TX, SIGN_BLOCK, SIGN_POP, SIGN_MESSAGE, SIGN_ATTESTATION,
    SIGN_NAME_TRANSFER,
)

# Reserved: never used for any other purpose, not usable by this reference.
RESERVED_TAGS = (
    "heartwood/asset-id/native/v1",
    "heartwood/escrow/time-lock/v1",
    "heartwood/offer-id/v1",
    "heartwood/sign/offer/v1",
)

# Retired or node-internal: listed so that they are never reused.
RETIRED_TAGS = (
    "heartwood/chain-id/v1",
    "heartwood/csd1/section",
    "heartwood/csd1/height",
    "heartwood/csd1/chain",
    "heartwood/pool/authorisation/v1",
    "heartwood/pool/verification/v1",
    "heartwood/p2p/listed-transaction/v1",
)

REGISTRY = frozenset(HASH_TAGS) | frozenset(SIGNING_TAGS)


class TagError(ValueError):
    pass


def _tag_bytes(tag):
    t = tag.encode("ascii") if isinstance(tag, str) else bytes(tag)
    if len(t) > MAX_TAG_LEN:
        raise TagError("tag longer than 64 bytes")
    if len(t) == 0:
        raise TagError("empty tag")
    return t


def th(tag, data=b""):
    """TH(tag, x). The tag must be in the registry (hash tags only)."""
    if tag not in HASH_TAGS:
        raise TagError("not a hash tag of the registry: %r" % (tag,))
    t = _tag_bytes(tag)
    return hashlib.sha256(bytes([len(t)]) + t + bytes(data)).digest()


def sm(tag, chain_id, context, digest):
    """SM(tag, d): the signing message. tag must be a signing tag."""
    if tag not in SIGNING_TAGS:
        raise TagError("not a signing tag of the registry: %r" % (tag,))
    if len(context) != 32 or len(digest) != 32:
        raise TagError("context and digest are 32 bytes")
    if not 0 <= chain_id < 1 << 64:
        raise TagError("chain id is a u64")
    t = _tag_bytes(tag)
    return bytes([len(t)]) + t + chain_id.to_bytes(8, "little") + bytes(context) + bytes(digest)


def sha256(data):
    """Plain SHA-256: the untagged hashes (off-chain digest, shuffle stream)."""
    return hashlib.sha256(bytes(data)).digest()
