//! The bodies of the asset operations (`docs/spec/assets.md`, sections 4.1 to 4.3 and
//! 4.10): `ASSET_CREATE` (3/0), `ASSET_METADATA_UPDATE` (3/1), the four authority operations (3/2
//! to 3/5) and `ASSET_EXIT` (3/12).
//!
//! `read` takes one body from a cursor and leaves the cursor after it, checking each field as soon
//! as it is read; `from_bytes` reads a whole body and refuses bytes after it (`trailing_bytes`);
//! `write` appends the body. A value of a body type always holds its field rules, so `write` cannot
//! fail and the bytes it writes read back to the same value.

use heartwood_primitives::{Address, AssetId};

use super::AssetBodyError;
use super::fields::{
    AssetName, AssetSymbol, AuthorityRole, Decimals, DistributionEntry, MetadataRef, MetadataUri,
    NAME_MAX, SYMBOL_MAX, URI_MAX, URI_MIN, check_distribution_count, check_distribution_entry,
    check_exit_amount, check_flag, check_supply,
};
use crate::utils::bytes::{Reader, Writer};

pub(super) fn read_u128(reader: &mut Reader<'_>) -> Result<u128, AssetBodyError> {
    Ok(u128::from_le_bytes(reader.array()?))
}

pub(super) fn read_asset(reader: &mut Reader<'_>) -> Result<AssetId, AssetBodyError> {
    Ok(AssetId::from_bytes(reader.array()?))
}

pub(super) fn read_address(reader: &mut Reader<'_>) -> Result<Address, AssetBodyError> {
    Ok(Address::from_bytes(reader.array()?))
}

/// Read a whole body with `read` and refuse any byte after it.
pub(super) fn whole<T>(
    bytes: &[u8],
    read: impl FnOnce(&mut Reader<'_>) -> Result<T, AssetBodyError>,
) -> Result<T, AssetBodyError> {
    let mut reader = Reader::new(bytes);
    let body = read(&mut reader)?;
    if !reader.is_empty() {
        return Err(AssetBodyError::TrailingBytes);
    }
    Ok(body)
}

pub(super) fn finish(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut writer = Writer::new();
    write(&mut writer);
    writer.into_vec()
}

/// In an `impl` of a body type that has `read` and `write`: `to_bytes`, and (named by type)
/// `from_bytes`, which reads a whole body.
macro_rules! body_bytes {
    (to_bytes) => {
        /// The body's bytes.
        pub fn to_bytes(&self) -> Vec<u8> {
            $crate::assets::bodies::finish(|writer| self.write(writer))
        }
    };
    ($body:ident) => {
        /// Read a whole body.
        pub fn from_bytes(bytes: &[u8]) -> Result<$body, $crate::assets::AssetBodyError> {
            $crate::assets::bodies::whole(bytes, $body::read)
        }

        body_bytes!(to_bytes);
    };
}
pub(super) use body_bytes;

/// A text field with a `u8` length: the length is checked against `max` before its bytes are read.
fn read_short_text<'a>(
    reader: &mut Reader<'a>,
    max: usize,
    refused: AssetBodyError,
) -> Result<&'a [u8], AssetBodyError> {
    let length = usize::from(reader.u8()?);
    if !(1..=max).contains(&length) {
        return Err(refused);
    }
    Ok(reader.bytes(length)?)
}

/// `has_metadata` and, when it is 1, `uri_len` (`u16`), the URI and the content hash. The URI's
/// length is checked before its bytes are read.
fn read_metadata(reader: &mut Reader<'_>) -> Result<Option<MetadataRef>, AssetBodyError> {
    if !check_flag(reader.u8()?)? {
        return Ok(None);
    }
    let length = usize::from(reader.u16_le()?);
    if !(URI_MIN..=URI_MAX).contains(&length) {
        return Err(AssetBodyError::InvalidMetadataUri);
    }
    let uri = MetadataUri::parse(reader.bytes(length)?)?;
    let content_hash = reader.array()?;
    Ok(Some(MetadataRef { uri, content_hash }))
}

fn write_metadata(writer: &mut Writer, metadata: Option<&MetadataRef>) {
    let Some(metadata) = metadata else {
        writer.u8(0);
        return;
    };
    writer.u8(1);
    let uri = metadata.uri.as_str().as_bytes();
    // A URI is at most 256 bytes (`MetadataUri::parse`), so its length fits a u16.
    writer.u16_le(u16::try_from(uri.len()).unwrap_or(u16::MAX));
    writer.bytes(uri);
    writer.bytes(&metadata.content_hash);
}

/// `ASSET_CREATE`: a new asset whose authority is the sender, with its whole supply credited at
/// creation: each listed recipient its amount, the sender the remainder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetCreate {
    /// The name.
    pub name: AssetName,
    /// The symbol.
    pub symbol: AssetSymbol,
    /// The decimals.
    pub decimals: Decimals,
    /// The supply in base units, at least 1.
    supply: u128,
    /// The hosted metadata document, if any.
    pub metadata: Option<MetadataRef>,
    /// The distribution list: 0 to 256 entries, recipients strictly increasing, the sum at most
    /// the supply.
    distribution: Vec<DistributionEntry>,
}

impl AssetCreate {
    /// A creation from checked fields; the supply and the list are checked here, entry by entry in
    /// the order of the list (`invalid_supply`, `count_out_of_range`, `invalid_distribution`,
    /// `distribution_exceeds_supply`). A builder sorts the list before it calls this.
    pub fn new(
        name: AssetName,
        symbol: AssetSymbol,
        decimals: Decimals,
        supply: u128,
        metadata: Option<MetadataRef>,
        distribution: Vec<DistributionEntry>,
    ) -> Result<AssetCreate, AssetBodyError> {
        let supply = check_supply(supply)?;
        let count =
            u16::try_from(distribution.len()).map_err(|_| AssetBodyError::CountOutOfRange)?;
        check_distribution_count(count)?;
        let mut running = 0;
        let mut previous = None;
        for entry in &distribution {
            running = check_distribution_entry(entry, previous, running, supply)?;
            previous = Some(&entry.recipient);
        }
        Ok(AssetCreate {
            name,
            symbol,
            decimals,
            supply,
            metadata,
            distribution,
        })
    }

    /// The supply in base units.
    pub fn supply(&self) -> u128 {
        self.supply
    }

    /// The distribution list.
    pub fn distribution(&self) -> &[DistributionEntry] {
        &self.distribution
    }

    /// The remainder credited to the sender: the supply less the list's sum.
    pub fn remainder(&self) -> u128 {
        // The list's sum is at most the supply (`AssetCreate::new` and `read` check it).
        let listed = self.distribution.iter().map(|entry| entry.amount);
        listed.fold(self.supply, u128::saturating_sub)
    }

    /// Read the body. Refusals in byte order: `invalid_asset_name` (its length, then its text),
    /// `invalid_asset_symbol` (likewise), `invalid_decimals`, `invalid_supply`, `bad_flag`,
    /// `invalid_metadata_uri` (its length, then its text), `count_out_of_range`, and per entry, read
    /// whole first (`truncated` inside it), `invalid_distribution` and
    /// `distribution_exceeds_supply`.
    pub fn read(reader: &mut Reader<'_>) -> Result<AssetCreate, AssetBodyError> {
        let name = read_short_text(reader, NAME_MAX, AssetBodyError::InvalidAssetName)?;
        let name = AssetName::parse(name)?;
        let symbol = read_short_text(reader, SYMBOL_MAX, AssetBodyError::InvalidAssetSymbol)?;
        let symbol = AssetSymbol::parse(symbol)?;
        let decimals = Decimals::new(reader.u8()?)?;
        let supply = check_supply(read_u128(reader)?)?;
        let metadata = read_metadata(reader)?;
        let count = check_distribution_count(reader.u16_le()?)?;
        let mut distribution: Vec<DistributionEntry> = Vec::with_capacity(usize::from(count));
        let mut running = 0;
        for _ in 0..count {
            let entry = DistributionEntry {
                recipient: read_address(reader)?,
                amount: read_u128(reader)?,
            };
            let previous = distribution.last().map(|last| &last.recipient);
            running = check_distribution_entry(&entry, previous, running, supply)?;
            distribution.push(entry);
        }
        Ok(AssetCreate {
            name,
            symbol,
            decimals,
            supply,
            metadata,
            distribution,
        })
    }

    body_bytes!(AssetCreate);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        // A name is at most 32 bytes and a symbol at most 12 (their parsers), so each length
        // fits a byte; the list holds at most 256 entries (`new` and `read`).
        let name = self.name.as_str().as_bytes();
        let symbol = self.symbol.as_str().as_bytes();
        writer.u8(u8::try_from(name.len()).unwrap_or(u8::MAX));
        writer.bytes(name);
        writer.u8(u8::try_from(symbol.len()).unwrap_or(u8::MAX));
        writer.bytes(symbol);
        writer.u8(self.decimals.get());
        writer.bytes(&self.supply.to_le_bytes());
        write_metadata(writer, self.metadata.as_ref());
        writer.u16_le(u16::try_from(self.distribution.len()).unwrap_or(u16::MAX));
        for entry in &self.distribution {
            writer.bytes(entry.recipient.as_bytes());
            writer.bytes(&entry.amount.to_le_bytes());
        }
    }
}

/// `ASSET_METADATA_UPDATE`: set or remove the pointer to an asset's hosted document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetMetadataUpdate {
    /// The asset.
    pub asset: AssetId,
    /// The new pointer, or `None` to remove it.
    pub metadata: Option<MetadataRef>,
}

impl AssetMetadataUpdate {
    /// Read the body: the asset, then `bad_flag` and `invalid_metadata_uri` in byte order.
    pub fn read(reader: &mut Reader<'_>) -> Result<AssetMetadataUpdate, AssetBodyError> {
        let asset = read_asset(reader)?;
        let metadata = read_metadata(reader)?;
        Ok(AssetMetadataUpdate { asset, metadata })
    }

    body_bytes!(AssetMetadataUpdate);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        write_metadata(writer, self.metadata.as_ref());
    }
}

/// `AUTHORITY_PROPOSE`: the asset authority proposes a new holder of a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityPropose {
    /// The asset.
    pub asset: AssetId,
    /// The role; only the asset authority exists.
    pub role: AuthorityRole,
    /// The proposed holder.
    pub holder: Address,
}

impl AuthorityPropose {
    /// Read the body: the asset, the role (`invalid_role` before the holder is read), the holder.
    pub fn read(reader: &mut Reader<'_>) -> Result<AuthorityPropose, AssetBodyError> {
        let asset = read_asset(reader)?;
        let role = AuthorityRole::from_byte(reader.u8()?)?;
        let holder = read_address(reader)?;
        Ok(AuthorityPropose {
            asset,
            role,
            holder,
        })
    }

    body_bytes!(AuthorityPropose);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        writer.u8(self.role.wire_value());
        writer.bytes(self.holder.as_bytes());
    }
}

/// The body of `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL` and `AUTHORITY_RENOUNCE`: an asset and a
/// role. The three operations share the layout and differ by type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityTarget {
    /// The asset.
    pub asset: AssetId,
    /// The role; only the asset authority exists.
    pub role: AuthorityRole,
}

impl AuthorityTarget {
    /// Read the body: the asset, then the role (`invalid_role`).
    pub fn read(reader: &mut Reader<'_>) -> Result<AuthorityTarget, AssetBodyError> {
        let asset = read_asset(reader)?;
        let role = AuthorityRole::from_byte(reader.u8()?)?;
        Ok(AuthorityTarget { asset, role })
    }

    body_bytes!(AuthorityTarget);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        writer.u8(self.role.wire_value());
    }
}

/// `ASSET_EXIT`: a burn of an asset other than ROOT that leaves the chain; the destination is the
/// envelope's memo, which consensus never reads. That the asset is not ROOT is a rule of the
/// handler (`root_cannot_exit`), not of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetExit {
    /// The asset.
    pub asset: AssetId,
    /// The amount in base units, at least 1.
    amount: u128,
}

impl AssetExit {
    /// An exit of `amount` base units (`invalid_exit_amount` for 0).
    pub fn new(asset: AssetId, amount: u128) -> Result<AssetExit, AssetBodyError> {
        let amount = check_exit_amount(amount)?;
        Ok(AssetExit { asset, amount })
    }

    /// The amount in base units.
    pub fn amount(&self) -> u128 {
        self.amount
    }

    /// Read the body: the asset, then the amount (`invalid_exit_amount`).
    pub fn read(reader: &mut Reader<'_>) -> Result<AssetExit, AssetBodyError> {
        let asset = read_asset(reader)?;
        let amount = check_exit_amount(read_u128(reader)?)?;
        Ok(AssetExit { asset, amount })
    }

    body_bytes!(AssetExit);

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) {
        writer.bytes(self.asset.as_bytes());
        writer.bytes(&self.amount.to_le_bytes());
    }
}

#[cfg(test)]
mod tests;
