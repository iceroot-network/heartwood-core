//! Bech32m (BIP-350) text coding, with the refusal order of the specification
//! (`docs/spec/primitives.md`, "Address text"): mixed case, then format, then checksum.
//!
//! Written from BIP-350 (BSD-2-Clause, Pieter Wuille): the checksum constant `0x2bc830a3`, the
//! polymod generators and the alphabet are the BIP's. Texts are at most 90 characters.

use crate::errors::Bech32Error;

/// The Bech32m checksum constant.
const CONSTANT: u32 = 0x2bc8_30a3;

/// The 32 symbols, by value.
const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The longest text.
pub const MAX_LENGTH: usize = 90;

/// The checksum's symbols.
const CHECKSUM_SYMBOLS: usize = 6;

const GENERATORS: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

fn polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for value in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATORS.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                chk ^= generator;
            }
        }
    }
    chk
}

/// The prefix expanded as BIP-350 defines it.
fn expanded(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter()
        .map(|c| c >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.iter().map(|c| c & 31))
}

/// The value of a lower case data character, if it is in the alphabet.
fn symbol_value(c: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|&a| a == c)
        .and_then(|p| u8::try_from(p).ok())
}

/// The character of a symbol value (the low five bits).
fn symbol_char(value: u8) -> char {
    ALPHABET
        .get(usize::from(value & 31))
        .copied()
        .map_or('q', char::from)
}

/// The text of the prefix `hrp` and the 5-bit symbols `data` (each below 32), lower case, with
/// the checksum. `hrp` must be lower case characters 33 to 126, and the text at most 90
/// characters.
pub fn encode(hrp: &str, data: &[u8]) -> Result<String, Bech32Error> {
    let bytes = hrp.as_bytes();
    if bytes.is_empty() || bytes.iter().any(|c| !(33..=126).contains(c)) {
        return Err(Bech32Error::Format);
    }
    if bytes.iter().any(u8::is_ascii_uppercase) {
        return Err(Bech32Error::MixedCase);
    }
    if data.iter().any(|&d| d >= 32) || bytes.len() + 1 + data.len() + CHECKSUM_SYMBOLS > MAX_LENGTH
    {
        return Err(Bech32Error::Format);
    }
    let checksum = polymod(
        expanded(bytes)
            .chain(data.iter().copied())
            .chain([0; CHECKSUM_SYMBOLS]),
    ) ^ CONSTANT;
    let mut text = String::with_capacity(bytes.len() + 1 + data.len() + CHECKSUM_SYMBOLS);
    text.push_str(hrp);
    text.push('1');
    for &d in data {
        text.push(symbol_char(d));
    }
    for i in 0..CHECKSUM_SYMBOLS {
        let shift = 5 * (CHECKSUM_SYMBOLS - 1 - i);
        text.push(symbol_char(((checksum >> shift) & 31) as u8));
    }
    Ok(text)
}

/// The lower case prefix and the 5-bit symbols (checksum removed) of `text`, or the first refusal:
/// mixed case, then format, then checksum.
pub fn decode(text: &str) -> Result<(String, Vec<u8>), Bech32Error> {
    let bytes = text.as_bytes();
    // Only ASCII letters count towards mixed case; any other character is the format's business.
    if bytes.iter().any(u8::is_ascii_lowercase) && bytes.iter().any(u8::is_ascii_uppercase) {
        return Err(Bech32Error::MixedCase);
    }
    if bytes.iter().any(|c| !(33..=126).contains(c)) || bytes.len() > MAX_LENGTH {
        return Err(Bech32Error::Format);
    }
    let lower = bytes.to_ascii_lowercase();
    let separator = match lower.iter().rposition(|&c| c == b'1') {
        Some(position) if position >= 1 => position,
        _ => return Err(Bech32Error::Format),
    };
    let (hrp, rest) = lower.split_at(separator);
    let rest = rest.get(1..).unwrap_or_default();
    if rest.len() < CHECKSUM_SYMBOLS {
        return Err(Bech32Error::Format);
    }
    let mut symbols = Vec::with_capacity(rest.len());
    for &c in rest {
        symbols.push(symbol_value(c).ok_or(Bech32Error::Format)?);
    }
    if polymod(expanded(hrp).chain(symbols.iter().copied())) != CONSTANT {
        return Err(Bech32Error::Checksum);
    }
    symbols.truncate(symbols.len() - CHECKSUM_SYMBOLS);
    // The characters are ASCII 33 to 126, so the prefix is valid UTF-8.
    let hrp = String::from_utf8_lossy(hrp).into_owned();
    Ok((hrp, symbols))
}

/// Regroup `data` from `from`-bit to `to`-bit groups, most significant bit first. With `pad`, a
/// short last group is filled with zero bits; without it, leftover bits of `from` or more, or
/// leftover bits that are not zero, are a refusal (`None`). A value of `data` that does not fit
/// in `from` bits is a refusal too.
pub fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(data.len() * from as usize / to as usize + 1);
    let max_value = (1u32 << to) - 1;
    for &value in data {
        if u32::from(value) >> from != 0 {
            return None;
        }
        acc = ((acc << from) | u32::from(value)) & ((1 << (from + to - 1)) - 1);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(u8::try_from((acc >> bits) & max_value).ok()?);
        }
    }
    if pad {
        if bits > 0 {
            out.push(u8::try_from((acc << (to - bits)) & max_value).ok()?);
        }
    } else if bits >= from || (acc << (to - bits)) & max_value != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP-350's valid Bech32m strings.
    const VALID: [&str; 5] = [
        "A1LQFN3A",
        "a1lqfn3a",
        "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
        "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
        "?1v759aa",
    ];

    /// BIP-350's invalid Bech32m strings, with the refusal this order gives.
    const INVALID: [(&str, Bech32Error); 9] = [
        ("\u{20}1xj0phk", Bech32Error::Format),
        ("\u{7f}1g6xzxy", Bech32Error::Format),
        ("\u{80}1vctc34", Bech32Error::Format),
        (
            "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
            Bech32Error::Format,
        ),
        ("qyrz8wqd2c9m", Bech32Error::Format),
        ("1qyrz8wqd2c9m", Bech32Error::Format),
        ("y1b0jsk6g", Bech32Error::Format),
        ("lt1igcx5c0", Bech32Error::Format),
        ("in1muywd", Bech32Error::Format),
    ];

    #[test]
    fn the_valid_strings_of_bip_350_decode_and_encode_again() {
        for text in VALID {
            let (hrp, data) = decode(text).unwrap();
            assert_eq!(encode(&hrp, &data).unwrap(), text.to_ascii_lowercase());
        }
    }

    #[test]
    fn the_invalid_strings_of_bip_350_are_refused() {
        for (text, error) in INVALID {
            assert_eq!(decode(text), Err(error), "{text:?}");
        }
        for text in ["mm1crxm3i", "au1s5cgom", "M1VUXWEZ", "16plkw9", "1p2gdwpf"] {
            assert!(decode(text).is_err(), "{text:?}");
        }
        assert_eq!(decode("M1VUXWEZ"), Err(Bech32Error::Checksum));
    }

    #[test]
    fn mixed_case_comes_before_every_other_refusal() {
        assert_eq!(decode("A1lqfn3a"), Err(Bech32Error::MixedCase));
        assert_eq!(decode("A1lqfn3\u{80}"), Err(Bech32Error::MixedCase));
        // Non-ASCII letters do not count as case.
        assert_eq!(decode("\u{c9}1lqfn3a"), Err(Bech32Error::Format));
    }

    #[test]
    fn a_text_over_ninety_characters_is_refused_before_its_checksum() {
        let data = vec![0u8; 84];
        assert_eq!(
            encode("a", &data).map(|t| t.len()),
            Err(Bech32Error::Format)
        );
        let long = format!("a1{}", "q".repeat(89));
        assert_eq!(decode(&long), Err(Bech32Error::Format));
    }

    #[test]
    fn convert_bits_round_trips_and_refuses_padding() {
        let bytes: Vec<u8> = (0..32).collect();
        let symbols = convert_bits(&bytes, 8, 5, true).unwrap();
        assert_eq!(symbols.len(), 52);
        assert_eq!(convert_bits(&symbols, 5, 8, false), Some(bytes));
        let mut dirty = symbols;
        if let Some(last) = dirty.last_mut() {
            *last |= 1;
        }
        assert_eq!(convert_bits(&dirty, 5, 8, false), None);
        assert_eq!(convert_bits(&[32], 5, 8, false), None);
    }
}
