//! The ids of the asset layer (`docs/spec/assets.md`, section 5).
//!
//! The native AssetID is `TH("heartwood/asset-id/native/v1", u64 chain_id ‖ genesis_hash ‖
//! creator ‖ u64 nonce)`, where the nonce is the `ASSET_CREATE` transaction's own nonce; a
//! time-locked entry's id is `TH("heartwood/escrow/time-lock/v1", txid ‖ u16 index)`; a
//! hash-locked entry's id is the id of the transaction that opens it; the hash lock is the plain
//! `SHA-256(secret)`, with no tag, so that the same lock works on another chain; an offer's id is
//! `TH("heartwood/offer-id/v1", the 141 unsigned bytes of the offer)`. Every
//! integer is little-endian, and `TH(tag, x)` is the registry's `SHA-256(u8 len(tag) ‖ tag ‖ x)`
//! ([`tagged_hash`] over the registry's tags [`DomainTag::NativeAssetId`],
//! [`DomainTag::EscrowTimeLock`] and [`DomainTag::OfferId`]).

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use heartwood_primitives::{Address, AssetId};

use crate::transactions::codec::TransactionId;

/// The id of an escrow entry: a time-locked entry's derived id, or a hash-locked entry's lock
/// transaction id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EscrowId([u8; 32]);

impl EscrowId {
    /// The id in `bytes`.
    pub const fn from_bytes(bytes: [u8; 32]) -> EscrowId {
        EscrowId(bytes)
    }

    /// The id's bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The id as 64 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// The id of entry `index` (counting from 0) of the time-locked transfer `txid`.
    pub fn time_lock(txid: &TransactionId, index: u16) -> EscrowId {
        let index = index.to_le_bytes();
        EscrowId(tagged_hash(DomainTag::EscrowTimeLock, &[&txid.0, &index]))
    }

    /// The id of the hash-locked entry that the lock transaction `txid` opens: the transaction's
    /// own id.
    pub const fn htlc(txid: &TransactionId) -> EscrowId {
        EscrowId(txid.0)
    }
}

/// The id of a swap offer: the tagged hash of its unsigned bytes ([`super::SwapOffer::id`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OfferId([u8; 32]);

impl OfferId {
    /// The id in `bytes`.
    pub const fn from_bytes(bytes: [u8; 32]) -> OfferId {
        OfferId(bytes)
    }

    /// The id's bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The id as 64 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// The id of an offer whose unsigned bytes are `unsigned`.
    pub(super) fn of_unsigned(unsigned: &[u8]) -> OfferId {
        OfferId(tagged_hash(DomainTag::OfferId, &[unsigned]))
    }
}

/// The hash lock of `secret`: its plain SHA-256, with no tag.
pub fn hash_lock(secret: &[u8; 32]) -> [u8; 32] {
    sha256(secret)
}

/// The AssetID that the creation by `creator` with the transaction nonce `nonce` derives on the
/// network of `chain_id` and `genesis_hash` (the genesis block's id).
///
/// The tag is the registry's [`DomainTag::NativeAssetId`]: `SHA-256(u8 len(tag) ‖ tag ‖ parts)`.
pub fn native_asset_id(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    creator: &Address,
    nonce: u64,
) -> AssetId {
    let chain = chain_id.to_le_bytes();
    let nonce = nonce.to_le_bytes();
    AssetId::from_bytes(tagged_hash(
        DomainTag::NativeAssetId,
        &[&chain, genesis_hash, creator.as_bytes(), &nonce],
    ))
}

#[cfg(test)]
mod tests;
