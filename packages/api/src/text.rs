//! The text forms of `docs/spec/api.md` section 1 and `primitives.md`: hexadecimal, addresses,
//! names, amounts and times, as they are read from a request and written into an answer.

use heartwood_primitives::errors::AmountError;
use heartwood_primitives::{Address, Amount, AssetId, Hrp, Name, hex};

use crate::errors::ApiError;

/// The only blockchain name of a `NetworkIdentifier`.
pub const BLOCKCHAIN: &str = "iceroot";

/// Lowercase hexadecimal of `bytes`.
pub fn hex_text(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// The `N` bytes of the fixed-size hexadecimal field `value`: a character outside `0-9a-f` is
/// `bad_hex` whatever the length, then any other length than twice `N` (odd lengths and the empty
/// text included) is `bad_length`. `field` is the name `details.field` shows.
pub fn parse_fixed<const N: usize>(value: &str, field: &str) -> Result<[u8; N], ApiError> {
    if !value.bytes().all(is_lower_hex) {
        return Err(ApiError::invalid("bad_hex", Some(field)));
    }
    if value.len() != N * 2 {
        return Err(ApiError::invalid("bad_length", Some(field)));
    }
    hex::decode_array::<N>(value).map_err(|_| ApiError::invalid("bad_length", Some(field)))
}

/// A 32-byte hash, id or asset id in hexadecimal.
pub fn parse_hash(value: &str, field: &str) -> Result<[u8; 32], ApiError> {
    parse_fixed::<32>(value, field)
}

/// The bytes of the variable-size hexadecimal field `value`: a character outside `0-9a-f` or an
/// odd length is `bad_hex`; the length of the bytes is judged by the field's own decoder.
pub fn parse_variable(value: &str, field: &str) -> Result<Vec<u8>, ApiError> {
    if !value.bytes().all(is_lower_hex) || !value.len().is_multiple_of(2) {
        return Err(ApiError::invalid("bad_hex", Some(field)));
    }
    hex::decode(value).map_err(|_| ApiError::invalid("bad_hex", Some(field)))
}

fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// An asset id in hexadecimal.
pub fn parse_asset(value: &str, field: &str) -> Result<AssetId, ApiError> {
    parse_hash(value, field).map(AssetId::from_bytes)
}

/// The Bech32m text of `address` under `hrp`, lowercase.
pub fn address_text(address: &Address, hrp: Hrp) -> String {
    address.to_text(hrp)
}

/// The address in `value`, which the network of `hrp` expects (all-uppercase text is accepted);
/// the refusal is the address code of `primitives.md` (`mixed_case`, `bad_format`, `bad_checksum`,
/// `wrong_network`, `bad_length`, `bad_padding`).
pub fn parse_address(value: &str, hrp: Hrp, field: &str) -> Result<Address, ApiError> {
    Address::parse(value, hrp).map_err(|error| ApiError::invalid(error.code(), Some(field)))
}

/// The name in `value` (1 to 20 lowercase letters): `bad_name` otherwise.
pub fn parse_name(value: &str, field: &str) -> Result<Name, ApiError> {
    Name::new(value).map_err(|error| ApiError::invalid(error.code(), Some(field)))
}

/// The amount in the decimal string `value` (`bad_amount_text`, `amount_overflow`).
pub fn parse_amount(value: &str, field: &str) -> Result<Amount, ApiError> {
    Amount::parse(value).map_err(|error: AmountError| ApiError::invalid(error.code(), Some(field)))
}

/// The decimal string of `units` base units.
pub fn amount_text(units: u128) -> String {
    units.to_string()
}

/// The decimal string of a signed amount of `magnitude` base units: a debit begins with one `-`
/// followed by a non-zero amount; zero is never written with a sign (`-0` is not a value).
pub fn signed_amount_text(magnitude: u128, debit: bool) -> String {
    if debit && magnitude != 0 {
        format!("-{magnitude}")
    } else {
        magnitude.to_string()
    }
}

/// A protocol timestamp (seconds since the network epoch) as milliseconds since 1970:
/// `(epoch + timestamp) × 1000` (section 1, "Heights and time").
pub fn unix_ms(epoch_seconds: u32, timestamp: u32) -> u64 {
    (u64::from(epoch_seconds) + u64::from(timestamp)) * 1000
}

/// The confirmations of a block or transaction at `height` with the chain at `tip`:
/// `tip − height + 1`, so the tip has one confirmation.
pub fn confirmations(tip: u32, height: u32) -> u64 {
    u64::from(tip.saturating_sub(height)) + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(error: &ApiError) -> &str {
        error
            .details
            .get("refusal")
            .and_then(|v| v.as_str())
            .unwrap_or("")
    }

    #[test]
    fn fixed_hex_judges_the_characters_before_the_length() {
        assert!(parse_hash(&"0a".repeat(32), "h").is_ok());
        assert_eq!(refusal(&parse_hash("0A", "h").unwrap_err()), "bad_hex");
        assert_eq!(
            refusal(&parse_hash(&format!("0x{}", "0a".repeat(31)), "h").unwrap_err()),
            "bad_hex"
        );
        assert_eq!(refusal(&parse_hash("", "h").unwrap_err()), "bad_length");
        assert_eq!(refusal(&parse_hash("abc", "h").unwrap_err()), "bad_length");
        assert_eq!(
            refusal(&parse_hash(&"0a".repeat(31), "h").unwrap_err()),
            "bad_length"
        );
    }

    #[test]
    fn variable_hex_with_an_odd_length_is_bad_hex() {
        assert_eq!(
            parse_variable("0a0b", "k").unwrap_or_default(),
            vec![10, 11]
        );
        assert_eq!(refusal(&parse_variable("0a0", "k").unwrap_err()), "bad_hex");
        assert_eq!(refusal(&parse_variable("0G", "k").unwrap_err()), "bad_hex");
    }

    #[test]
    fn amounts_follow_the_digit_rules_of_primitives() {
        assert_eq!(parse_amount("0", "a").map(Amount::units).unwrap_or(1), 0);
        assert_eq!(
            parse_amount("340282366920938463463374607431768211455", "a")
                .map(Amount::units)
                .unwrap_or(0),
            u128::MAX
        );
        assert_eq!(
            refusal(&parse_amount("01", "a").unwrap_err()),
            "bad_amount_text"
        );
        assert_eq!(
            refusal(&parse_amount("-1", "a").unwrap_err()),
            "bad_amount_text"
        );
        assert_eq!(
            refusal(&parse_amount("1.5", "a").unwrap_err()),
            "bad_amount_text"
        );
        assert_eq!(
            refusal(&parse_amount("340282366920938463463374607431768211456", "a").unwrap_err()),
            "amount_overflow"
        );
    }

    #[test]
    fn signed_amounts_never_write_minus_zero() {
        assert_eq!(signed_amount_text(5, true), "-5");
        assert_eq!(signed_amount_text(5, false), "5");
        assert_eq!(signed_amount_text(0, true), "0");
    }

    #[test]
    fn times_and_confirmations_follow_section_one() {
        // The example network: epoch 2026-01-01T00:00:00Z, block 2 at 8 seconds.
        assert_eq!(unix_ms(1_767_225_600, 8), 1_767_225_608_000);
        assert_eq!(confirmations(2, 2), 1);
        assert_eq!(confirmations(2, 1), 2);
    }

    #[test]
    fn addresses_of_the_example_network_round_trip_and_other_networks_are_refused() {
        let text = "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry";
        let address = parse_address(text, Hrp::Tice, "address").unwrap();
        assert_eq!(address_text(&address, Hrp::Tice), text);
        assert!(parse_address(&text.to_uppercase(), Hrp::Tice, "address").is_ok());
        let other = address_text(&address, Hrp::Ice);
        assert_eq!(
            refusal(&parse_address(&other, Hrp::Tice, "address").unwrap_err()),
            "wrong_network"
        );
    }

    #[test]
    fn names_are_one_to_twenty_lowercase_letters() {
        assert!(parse_name("exampleval", "name").is_ok());
        assert_eq!(
            refusal(&parse_name("Example", "name").unwrap_err()),
            "bad_name"
        );
        assert_eq!(refusal(&parse_name("", "name").unwrap_err()), "bad_name");
    }
}
