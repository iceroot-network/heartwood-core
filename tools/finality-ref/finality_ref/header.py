"""Block header version 1: the unsigned bytes, the block id and the signing message.

Offsets (all integers little-endian):
    0   1  header_version (1)
    1   4  timestamp
    5   4  height
    9  32  previous_block
   41   4  number_of_transactions
   45  16  total_fee
   61  16  reward
   77   4  payload_length
   81  32  payload_root
  113  32  witness_root
  145  32  economics_hash
  177  32  producer
  209   4  max_height_previously_forged
  213   4  max_height_prevoted
  217  32  validator_set_hash   (in every header; 249 bytes in all)

The chain's header is the 249-byte form. The reference can also read and write a 217-byte form
(`set_hash=None`), kept only so that the comparison figures and the vector records that use it stay
valid; no network setting selects it.
"""
import struct
from dataclasses import dataclass, field, replace
from typing import Optional

from .hashing import TAG_BLOCK_ID, TAG_SIGN_BLOCK, signing_message, th

OFF_PRODUCER = 177
OFF_MHPF = 209
OFF_MHP = 213
OFF_SET_HASH = 217
LEN_WITH_SET_HASH = 249
LEN_WITHOUT = 217
WITNESS_LEN = 3312  # one ML-DSA-65 signature in the witness framing; opaque here


class HeaderError(ValueError):
    pass


@dataclass(frozen=True)
class Header:
    height: int
    producer: bytes                      # 32-byte account
    mhpf: int = 0                        # max_height_previously_forged
    mhp: int = 0                         # max_height_prevoted
    version: int = 1
    timestamp: int = 0
    previous_block: bytes = bytes(32)
    number_of_transactions: int = 0
    total_fee: int = 0
    reward: int = 0
    payload_length: int = 0
    payload_root: bytes = bytes(32)
    witness_root: bytes = bytes(32)
    economics_hash: bytes = bytes(32)
    set_hash: Optional[bytes] = field(default=bytes(32))   # None: the 217-byte comparison form, not a chain layout

    def encode(self) -> bytes:
        if len(self.producer) != 32:
            raise HeaderError("producer length")
        for name in ("previous_block", "payload_root", "witness_root", "economics_hash"):
            if len(getattr(self, name)) != 32:
                raise HeaderError(name + " length")
        out = bytearray()
        out.append(self.version)
        out += struct.pack("<II", self.timestamp, self.height)
        out += self.previous_block
        out += struct.pack("<I", self.number_of_transactions)
        out += self.total_fee.to_bytes(16, "little")
        out += self.reward.to_bytes(16, "little")
        out += struct.pack("<I", self.payload_length)
        out += self.payload_root + self.witness_root + self.economics_hash + self.producer
        out += struct.pack("<II", self.mhpf, self.mhp)
        if self.set_hash is not None:
            if len(self.set_hash) != 32:
                raise HeaderError("set hash length")
            out += self.set_hash
        return bytes(out)

    @staticmethod
    def decode(data: bytes) -> "Header":
        if len(data) not in (LEN_WITH_SET_HASH, LEN_WITHOUT):
            raise HeaderError("header length %d" % len(data))
        if data[0] != 1:
            raise HeaderError("unknown header version")
        ts, height = struct.unpack_from("<II", data, 1)
        (ntx,) = struct.unpack_from("<I", data, 41)
        (plen,) = struct.unpack_from("<I", data, 77)
        mhpf, mhp = struct.unpack_from("<II", data, OFF_MHPF)
        return Header(
            height=height, producer=data[OFF_PRODUCER:OFF_PRODUCER + 32], mhpf=mhpf, mhp=mhp,
            version=data[0], timestamp=ts, previous_block=data[9:41], number_of_transactions=ntx,
            total_fee=int.from_bytes(data[45:61], "little"),
            reward=int.from_bytes(data[61:77], "little"), payload_length=plen,
            payload_root=data[81:113], witness_root=data[113:145], economics_hash=data[145:177],
            set_hash=data[OFF_SET_HASH:OFF_SET_HASH + 32] if len(data) == LEN_WITH_SET_HASH else None)

    def block_id(self) -> bytes:
        return th(TAG_BLOCK_ID, self.encode())

    def signing_message(self, chain_id: int, genesis_hash: bytes) -> bytes:
        return signing_message(TAG_SIGN_BLOCK, chain_id, genesis_hash, self.block_id())

    def with_(self, **kw) -> "Header":
        return replace(self, **kw)


def check_fields_zero(h: Header) -> bool:
    """Before the fields are lifted all three finality values must be zero."""
    return h.mhpf == 0 and h.mhp == 0 and (h.set_hash is None or h.set_hash == bytes(32))
