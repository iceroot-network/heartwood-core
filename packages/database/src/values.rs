//! Conversions between the rows' Rust values and their columns: amounts as 16-byte big-endian
//! BLOBs, fixed-length byte strings, counters, and the text forms of the `meta` values.

use crate::errors::DatabaseError;

/// A stored value that cannot be read back, for `table`.
pub(crate) fn corrupt(table: &'static str, detail: impl Into<String>) -> DatabaseError {
    DatabaseError::CorruptRow {
        table,
        detail: detail.into(),
    }
}

/// A row refused for writing, for `table`.
pub(crate) fn invalid(table: &'static str, detail: impl Into<String>) -> DatabaseError {
    DatabaseError::InvalidRow {
        table,
        detail: detail.into(),
    }
}

/// An amount as its column: 16 bytes, big-endian, so that byte order is numeric order.
pub(crate) fn amount_blob(amount: u128) -> [u8; 16] {
    amount.to_be_bytes()
}

/// An amount from its column.
pub(crate) fn read_amount(table: &'static str, bytes: &[u8]) -> Result<u128, DatabaseError> {
    let array: [u8; 16] = bytes
        .try_into()
        .map_err(|_| corrupt(table, "an amount is not 16 bytes"))?;
    Ok(u128::from_be_bytes(array))
}

/// A fixed-length byte string from its column.
pub(crate) fn read_array<const N: usize>(
    table: &'static str,
    what: &'static str,
    bytes: &[u8],
) -> Result<[u8; N], DatabaseError> {
    bytes
        .try_into()
        .map_err(|_| corrupt(table, format!("{what} is not {N} bytes")))
}

/// A `u32` from an INTEGER column.
pub(crate) fn read_u32(
    table: &'static str,
    what: &'static str,
    value: i64,
) -> Result<u32, DatabaseError> {
    u32::try_from(value).map_err(|_| corrupt(table, format!("{what} {value} is out of range")))
}

/// A `u8` from an INTEGER column.
pub(crate) fn read_u8(
    table: &'static str,
    what: &'static str,
    value: i64,
) -> Result<u8, DatabaseError> {
    u8::try_from(value).map_err(|_| corrupt(table, format!("{what} {value} is out of range")))
}

/// A `u16` from an INTEGER column.
pub(crate) fn read_u16(
    table: &'static str,
    what: &'static str,
    value: i64,
) -> Result<u16, DatabaseError> {
    u16::try_from(value).map_err(|_| corrupt(table, format!("{what} {value} is out of range")))
}

/// Lower-case hex of 32 bytes, the text form of an id in `meta`.
pub(crate) fn hex32(bytes: &[u8; 32]) -> String {
    let digit = |value: u8| char::from_digit(u32::from(value), 16).unwrap_or('0');
    let mut text = String::with_capacity(64);
    for byte in bytes {
        text.push(digit(byte >> 4));
        text.push(digit(byte & 15));
    }
    text
}

/// 32 bytes from lower-case hex.
pub(crate) fn parse_hex32(table: &'static str, text: &str) -> Result<[u8; 32], DatabaseError> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return Err(corrupt(table, "an id is not 64 hex digits"));
    }
    let nibble = |digit: u8| -> Result<u8, DatabaseError> {
        match digit {
            b'0'..=b'9' => Ok(digit - b'0'),
            b'a'..=b'f' => Ok(digit - b'a' + 10),
            _ => Err(corrupt(
                table,
                "an id holds a character that is not lower-case hex",
            )),
        }
    };
    let mut out = [0u8; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (slot, [high, low]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Ok(out)
}
