//! The asset record (`docs/spec/assets.md` section 9.1) and the one writer of its bytes.
//!
//! The record holds what the asset is (`id`, name, symbol, decimals), its metadata pointer and its
//! asset authority. The four counters of an asset are not in the record: they live in the supply
//! ledger and in the `supply` section of the digest only, so there is one home for each figure
//! ([`crate::supply::SupplyLedger`]). ROOT has no stored record: its asset authority is the
//! protocol's ([`crate::assets::registry::AssetRegistry::slot_of`]).

use heartwood_crypto::assets::{AssetName, AssetSymbol, Decimals, MetadataRef, MetadataUri};
use heartwood_crypto::utils::bytes::Writer;
use heartwood_primitives::{Address, AssetId};

/// Who holds a role of an asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthoritySlot {
    /// The protocol holds it: ROOT's record, and every record the first asset migration gives.
    Protocol,
    /// An account holds it, with the holder it proposed, if any.
    Held {
        /// The holder.
        holder: Address,
        /// The proposed next holder.
        pending: Option<Address>,
    },
    /// Nobody holds it any more.
    Renounced,
}

/// The roles of an asset: only the asset authority exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authorities {
    /// The asset authority.
    pub asset: AuthoritySlot,
}

/// The record of one asset: ID's record with the metadata pointer and the asset authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRecord {
    /// The AssetID.
    pub id: AssetId,
    /// The name.
    pub name: AssetName,
    /// The symbol.
    pub symbol: AssetSymbol,
    /// The decimals.
    pub decimals: Decimals,
    /// The hosted metadata document, if any.
    pub metadata: Option<MetadataRef>,
    /// The roles.
    pub authorities: Authorities,
}

impl AssetRecord {
    /// The record a creation makes: no metadata yet, the asset authority held by `creator`.
    pub fn native(
        id: AssetId,
        name: AssetName,
        symbol: AssetSymbol,
        decimals: Decimals,
        creator: Address,
    ) -> AssetRecord {
        AssetRecord {
            id,
            name,
            symbol,
            decimals,
            metadata: None,
            authorities: Authorities {
                asset: AuthoritySlot::Held {
                    holder: creator,
                    pending: None,
                },
            },
        }
    }

    /// The record's bytes after its id, as the digest's `assets` section and the stored record
    /// write them: `u8 origin (0 native) ‖ u8 name_len ‖ name ‖ u8 symbol_len ‖ symbol ‖
    /// u8 decimals ‖ metadata ‖ slot`. The one writer of both.
    pub fn put_body(&self, writer: &mut Writer) {
        writer.u8(0);
        put_text(writer, self.name.as_str());
        put_text(writer, self.symbol.as_str());
        writer.u8(self.decimals.get());
        put_metadata(writer, self.metadata.as_ref());
        put_slot(writer, &self.authorities.asset);
    }
}

/// `u8 len ‖ bytes`, for a name or a symbol (at most 32 bytes).
fn put_text(writer: &mut Writer, text: &str) {
    let bytes = text.as_bytes();
    writer.u8(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
    writer.bytes(bytes);
}

/// `00`, or `01 ‖ u16 uri_len ‖ uri ‖ [32] content_hash`.
pub fn put_metadata(writer: &mut Writer, metadata: Option<&MetadataRef>) {
    match metadata {
        None => writer.u8(0),
        Some(pointer) => {
            writer.u8(1);
            let uri = pointer.uri.as_str().as_bytes();
            writer.u16_le(u16::try_from(uri.len()).unwrap_or(u16::MAX));
            writer.bytes(uri);
            writer.bytes(&pointer.content_hash);
        }
    }
}

/// `00` (protocol), `01 ‖ [32] holder ‖ (00 | 01 ‖ [32] pending)` (held) or `02` (renounced).
pub fn put_slot(writer: &mut Writer, slot: &AuthoritySlot) {
    match slot {
        AuthoritySlot::Protocol => writer.u8(0),
        AuthoritySlot::Held { holder, pending } => {
            writer.u8(1);
            writer.bytes(holder.as_bytes());
            match pending {
                None => writer.u8(0),
                Some(pending) => {
                    writer.u8(1);
                    writer.bytes(pending.as_bytes());
                }
            }
        }
        AuthoritySlot::Renounced => writer.u8(2),
    }
}

/// A metadata pointer from its URI bytes and hash, or `None` when the URI is not a valid one.
pub fn metadata_of(uri: &[u8], content_hash: [u8; 32]) -> Option<MetadataRef> {
    MetadataUri::parse(uri)
        .ok()
        .map(|uri| MetadataRef { uri, content_hash })
}
