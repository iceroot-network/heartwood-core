"""Ids, tags and signing messages of the asset layer (docs/spec/assets.md, "Ids, tags and signing messages")."""

from .base import SIGNING_TAGS, TAGS, Refusal, sha256, sm, th, u16, u64
from .codec import OFFER_UNSIGNED_LEN, encode_offer_unsigned


def native_asset_id(chain_id, genesis_hash, creator, nonce):
    """TH("heartwood/asset-id/native/v1", u64 chain_id || genesis_hash || creator || u64 nonce)."""
    return th(TAGS["asset_id_native"], u64(chain_id) + genesis_hash + creator + u64(nonce))


def time_lock_entry_id(txid, index):
    """TH("heartwood/escrow/time-lock/v1", txid || u16 index)."""
    return th(TAGS["escrow_time_lock"], txid + u16(index))


def htlc_lock_id(txid):
    """A hash-locked entry's id is the id of the transaction that opened it."""
    return txid


def offer_id(offer):
    unsigned = encode_offer_unsigned(offer)
    assert len(unsigned) == OFFER_UNSIGNED_LEN
    return th(TAGS["offer_id"], unsigned)


def offer_signing_message(chain_id, genesis_hash, oid):
    """SM("heartwood/sign/offer/v1", offer id)."""
    return sm(SIGNING_TAGS["offer"], chain_id, genesis_hash, oid)


def hash_lock(secret):
    """The plain SHA-256 of a 32-byte secret, with no tag, so that the same lock works on another chain."""
    if len(secret) != 32:
        raise Refusal("invalid_secret_length")
    return sha256(secret)
