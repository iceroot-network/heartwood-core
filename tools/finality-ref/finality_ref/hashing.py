"""Tagged hashing and signing messages.

TH(tag, x) = SHA-256(u8(len(tag)) || tag || x), the tag ASCII and at most 64 bytes.
SM(tag, digest) = u8(len(tag)) || tag || u64le(chain_id) || genesis_hash(32) || digest(32).
"""
import hashlib
import struct

TAG_BLOCK_ID = b"heartwood/block-id/v1"
TAG_SIGN_BLOCK = b"heartwood/sign/block/v1"
TAG_SET = b"heartwood/validator-set/v1"
TAG_EVIDENCE = b"heartwood/evidence/v1"
TAG_RECOVERY = b"heartwood/recovery/v1"


def th(tag: bytes, data: bytes) -> bytes:
    if not (0 < len(tag) <= 64):
        raise ValueError("tag length")
    return hashlib.sha256(bytes([len(tag)]) + tag + data).digest()


def signing_message(tag: bytes, chain_id: int, genesis_hash: bytes, digest: bytes) -> bytes:
    if len(genesis_hash) != 32 or len(digest) != 32:
        raise ValueError("hash length")
    return bytes([len(tag)]) + tag + struct.pack("<Q", chain_id) + genesis_hash + digest


def u32(x: int) -> bytes:
    return struct.pack("<I", x)


def u64(x: int) -> bytes:
    return struct.pack("<Q", x)
