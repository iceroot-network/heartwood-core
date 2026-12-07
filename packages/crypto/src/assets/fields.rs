//! The field rules of the asset operations (`docs/spec/assets.md`, section 3).
//!
//! Each field type is built only by its parser, so a value of the type always holds the rule.
//! The refused code points of a name and the space separators are tables of the specification,
//! never taken from a Unicode library: a later Unicode version changes nothing.

use heartwood_primitives::Address;

use super::AssetBodyError;

/// The longest name, in bytes.
pub const NAME_MAX: usize = 32;
/// The longest symbol, in bytes.
pub const SYMBOL_MAX: usize = 12;
/// The most decimals an asset may have.
pub const DECIMALS_MAX: u8 = 18;
/// The shortest metadata URI, in bytes.
pub const URI_MIN: usize = 8;
/// The longest metadata URI, in bytes.
pub const URI_MAX: usize = 256;
/// The schemes a metadata URI may begin with.
pub const URI_SCHEMES: [&str; 2] = ["https://", "ipfs://"];
/// The most entries of a creation's distribution list.
pub const DISTRIBUTION_MAX: u16 = 256;

/// The code points a name may never contain, as inclusive ranges in ascending order: the C0 and
/// C1 controls and DEL, every code point of Unicode 15.1's `Default_Ignorable_Code_Point`, the line
/// and paragraph separators, the interlinear annotation characters and the braille blank.
pub const REFUSED_CODE_POINTS: [(u32, u32); 22] = [
    (0x0000, 0x001F),
    (0x007F, 0x009F),
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x2028, 0x2029),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0xFFF9, 0xFFFB),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// The space separators (Unicode category Zs) other than U+0020: a name may hold none of them.
pub const SPACE_SEPARATORS: [u32; 16] = [
    0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009,
    0x200A, 0x202F, 0x205F, 0x3000,
];

fn is_refused(c: char) -> bool {
    let point = u32::from(c);
    REFUSED_CODE_POINTS
        .iter()
        .any(|&(low, high)| (low..=high).contains(&point))
        || SPACE_SEPARATORS.contains(&point)
}

/// An asset's name: 1 to 32 bytes of well-formed UTF-8 with none of the refused code points and
/// none of the other space separators, and U+0020 never first, never last and never next to
/// another U+0020 (`invalid_asset_name`). No normalisation is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetName(String);

impl AssetName {
    /// The name in `bytes`, or `invalid_asset_name`.
    pub fn parse(bytes: &[u8]) -> Result<AssetName, AssetBodyError> {
        let refused = AssetBodyError::InvalidAssetName;
        if !(1..=NAME_MAX).contains(&bytes.len()) {
            return Err(refused);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| refused)?;
        if text.chars().any(is_refused)
            || text.starts_with(' ')
            || text.ends_with(' ')
            || text.contains("  ")
        {
            return Err(refused);
        }
        Ok(AssetName(text.to_owned()))
    }

    /// The name's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An asset's symbol: 1 to 12 bytes, each `A` to `Z` or `0` to `9` (`invalid_asset_symbol`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetSymbol(String);

impl AssetSymbol {
    /// The symbol in `bytes`, or `invalid_asset_symbol`.
    pub fn parse(bytes: &[u8]) -> Result<AssetSymbol, AssetBodyError> {
        let allowed = |byte: &u8| byte.is_ascii_uppercase() || byte.is_ascii_digit();
        if !(1..=SYMBOL_MAX).contains(&bytes.len()) || !bytes.iter().all(allowed) {
            return Err(AssetBodyError::InvalidAssetSymbol);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| AssetBodyError::InvalidAssetSymbol)?;
        Ok(AssetSymbol(text.to_owned()))
    }

    /// The symbol's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An asset's decimals: 0 to 18 (`invalid_decimals`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decimals(u8);

impl Decimals {
    /// `value` as decimals, or `invalid_decimals`.
    pub const fn new(value: u8) -> Result<Decimals, AssetBodyError> {
        if value > DECIMALS_MAX {
            return Err(AssetBodyError::InvalidDecimals);
        }
        Ok(Decimals(value))
    }

    /// The number of decimals.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A supply: 1 to 2^128 - 1 base units (`invalid_supply`).
pub const fn check_supply(supply: u128) -> Result<u128, AssetBodyError> {
    if supply == 0 {
        return Err(AssetBodyError::InvalidSupply);
    }
    Ok(supply)
}

/// A flag byte: 0 or 1 (`bad_flag`).
pub const fn check_flag(byte: u8) -> Result<bool, AssetBodyError> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(AssetBodyError::BadFlag),
    }
}

/// A metadata URI: 8 to 256 bytes, each 0x21 to 0x7E, beginning with `https://` or `ipfs://` and
/// longer than its prefix (`invalid_metadata_uri`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataUri(String);

impl MetadataUri {
    /// The URI in `bytes`, or `invalid_metadata_uri`.
    pub fn parse(bytes: &[u8]) -> Result<MetadataUri, AssetBodyError> {
        let refused = AssetBodyError::InvalidMetadataUri;
        if !(URI_MIN..=URI_MAX).contains(&bytes.len())
            || !bytes.iter().all(|byte| (0x21..=0x7E).contains(byte))
        {
            return Err(refused);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| refused)?;
        let scheme = URI_SCHEMES.iter().find(|scheme| text.starts_with(*scheme));
        match scheme {
            Some(scheme) if text.len() > scheme.len() => Ok(MetadataUri(text.to_owned())),
            _ => Err(refused),
        }
    }

    /// The URI's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The pointer to an asset's hosted metadata document: a URI and the document's SHA-256, always
/// together. Consensus stores the hash and never computes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataRef {
    /// Where the document is hosted.
    pub uri: MetadataUri,
    /// The SHA-256 of the hosted document.
    pub content_hash: [u8; 32],
}

/// The role of an authority operation. Only the asset authority exists; the byte stays in the
/// layouts so that no later role needs a new type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthorityRole {
    /// The asset authority, role 0.
    Asset = 0,
}

impl AuthorityRole {
    /// The role of the byte `byte`; any value other than 0 is `invalid_role`.
    pub const fn from_byte(byte: u8) -> Result<AuthorityRole, AssetBodyError> {
        match byte {
            0 => Ok(AuthorityRole::Asset),
            _ => Err(AssetBodyError::InvalidRole),
        }
    }

    /// The role's byte.
    pub const fn wire_value(self) -> u8 {
        self as u8
    }
}

/// One entry of a creation's distribution list: a recipient credited `amount` base units at the
/// creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DistributionEntry {
    /// The recipient's address; any 32 bytes, an account need not exist.
    pub recipient: Address,
    /// The amount in base units; at least 1.
    pub amount: u128,
}

/// A distribution list's count: 0 to 256 (`count_out_of_range`).
pub const fn check_distribution_count(count: u16) -> Result<u16, AssetBodyError> {
    if count > DISTRIBUTION_MAX {
        return Err(AssetBodyError::CountOutOfRange);
    }
    Ok(count)
}

/// One entry of a distribution list, checked in the order of section 4.1: the recipient above the
/// previous one in byte order (`invalid_distribution`, which covers a repeat), the amount at least
/// 1 (`invalid_distribution`), the running sum at most `supply` (`distribution_exceeds_supply`).
/// The amount is compared with the room left, `supply - running`, and never added past `supply`,
/// so no overflow can arise. Returns the running sum after the entry.
pub fn check_distribution_entry(
    entry: &DistributionEntry,
    previous: Option<&Address>,
    running: u128,
    supply: u128,
) -> Result<u128, AssetBodyError> {
    if previous.is_some_and(|previous| entry.recipient <= *previous) || entry.amount == 0 {
        return Err(AssetBodyError::InvalidDistribution);
    }
    match supply.checked_sub(running) {
        Some(room) if entry.amount <= room => Ok(running + entry.amount),
        _ => Err(AssetBodyError::DistributionExceedsSupply),
    }
}

/// The most ids a time-locked claim names, whatever the milestone's entry limit.
pub const CLAIM_IDS_MAX: u16 = 256;

/// The last slot a header can express at a block time of `block_time_seconds`:
/// `floor((2^32 - 1) / blockTime)`, the header's timestamp being a `u32` count of seconds
/// (536,870,911 at the 8 seconds of every network of this release). The block time is the
/// milestone's; a block time of 0, which the milestone loader never accepts, gives 0.
pub const fn last_slot(block_time_seconds: u16) -> u32 {
    match u32::MAX.checked_div(block_time_seconds as u32) {
        Some(slot) => slot,
        None => 0,
    }
}

/// An unlock slot: at most `last_slot` ([`last_slot`] of the block time in force),
/// `invalid_unlock_slot` otherwise.
pub const fn check_unlock_slot(slot: u32, last_slot: u32) -> Result<u32, AssetBodyError> {
    if slot > last_slot {
        return Err(AssetBodyError::InvalidUnlockSlot);
    }
    Ok(slot)
}

/// An amount of an entry, a lock or a side of an offer: at least 1 base unit (`amount_zero`).
pub const fn check_amount(amount: u128) -> Result<u128, AssetBodyError> {
    if amount == 0 {
        return Err(AssetBodyError::AmountZero);
    }
    Ok(amount)
}

/// An exit's amount: at least 1 base unit (`invalid_exit_amount`).
pub const fn check_exit_amount(amount: u128) -> Result<u128, AssetBodyError> {
    if amount == 0 {
        return Err(AssetBodyError::InvalidExitAmount);
    }
    Ok(amount)
}

#[cfg(test)]
mod tests;
