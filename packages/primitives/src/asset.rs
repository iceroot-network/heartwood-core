//! Asset ids and the constants of ROOT (`docs/spec/primitives.md`, "Asset id").
//!
//! An asset id is 32 bytes. ROOT, the native token, has the reserved id of 32 zero bytes. A
//! request that names no asset means ROOT. The text form is 64 lower case hexadecimal digits.

use crate::amount::Amount;
use crate::errors::AssetError;

/// ROOT has 18 decimals: 1 ROOT is 10^18 base units.
pub const ROOT_DECIMALS: u32 = 18;

/// One ROOT in base units.
pub const ONE_ROOT: Amount = Amount::new(1_000_000_000_000_000_000);

/// The genesis supply of ROOT in base units: 100,000,000 ROOT.
pub const ROOT_GENESIS_SUPPLY: Amount = Amount::new(100_000_000 * 1_000_000_000_000_000_000);

/// An asset id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AssetId([u8; 32]);

impl AssetId {
    /// ROOT: 32 zero bytes.
    pub const ROOT: AssetId = AssetId([0; 32]);

    /// The asset id with the 32 bytes `bytes`.
    pub const fn from_bytes(bytes: [u8; 32]) -> AssetId {
        AssetId(bytes)
    }

    /// The 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether this is ROOT.
    pub fn is_root(&self) -> bool {
        *self == AssetId::ROOT
    }

    /// The asset id of 64 lower case hexadecimal digits. A character outside `0-9a-f` is
    /// [`AssetError::BadHex`] (checked first, whatever the length); lower case hexadecimal of
    /// another length is [`AssetError::BadLength`].
    pub fn parse_hex(text: &str) -> Result<AssetId, AssetError> {
        let bytes = text.as_bytes();
        if bytes
            .iter()
            .any(|c| !matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(AssetError::BadHex);
        }
        if bytes.len() != 64 {
            return Err(AssetError::BadLength);
        }
        let (pairs, _) = bytes.as_chunks::<2>();
        let mut id = [0u8; 32];
        for (out, [high, low]) in id.iter_mut().zip(pairs) {
            *out = (nibble(*high) << 4) | nibble(*low);
        }
        Ok(AssetId(id))
    }

    /// The 64 lower case hexadecimal digits.
    pub fn to_hex(&self) -> String {
        crate::hex::encode(&self.0)
    }
}

/// The value of a lower case hexadecimal digit (already checked).
fn nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        _ => digit - b'a' + 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_32_zero_bytes_with_18_decimals() {
        assert!(AssetId::ROOT.is_root());
        assert_eq!(AssetId::ROOT.as_bytes(), &[0; 32]);
        assert_eq!(ONE_ROOT.units(), 10u128.pow(18));
        assert_eq!(ROOT_GENESIS_SUPPLY.units(), 10u128.pow(26));
        assert_eq!(ROOT_DECIMALS, 18);
    }

    #[test]
    fn the_text_form_is_64_lower_case_digits() {
        let id = AssetId::parse_hex(&"ab".repeat(32)).unwrap();
        assert!(!id.is_root());
        assert_eq!(id.to_hex(), "ab".repeat(32));
        assert_eq!(AssetId::parse_hex(&"0".repeat(64)), Ok(AssetId::ROOT));
        assert_eq!(
            AssetId::parse_hex(&"0".repeat(63)),
            Err(AssetError::BadLength)
        );
        assert_eq!(
            AssetId::parse_hex(&"0".repeat(65)),
            Err(AssetError::BadLength)
        );
        assert_eq!(AssetId::parse_hex(""), Err(AssetError::BadLength));
        assert_eq!(
            AssetId::parse_hex(&"0".repeat(63).replace('0', "A")),
            Err(AssetError::BadHex)
        );
        let upper = format!("{}A", "0".repeat(63));
        assert_eq!(AssetId::parse_hex(&upper), Err(AssetError::BadHex));
        // A non-hex character wins over a wrong length.
        assert_eq!(AssetId::parse_hex("zz"), Err(AssetError::BadHex));
    }
}
