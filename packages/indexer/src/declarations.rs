//! The declaration memo (`indexer.md` section 5): who runs a validator, in the memo of a
//! transaction its account sends.
//!
//! [`parse`] judges one memo by the grammar and the rules of the values; the memos that count and
//! the one that applies are picked by [`crate::source`] from the history.

/// The text every declaration starts with.
pub const PREFIX: &str = "iceroot:decl:v1";

/// The longest memo (`primitives.md`).
pub const MEMO_MAX_BYTES: usize = 255;

/// The longest decoded value, in bytes.
const VALUE_MAX_BYTES: usize = 64;

/// What a well-formed declaration states; a field the memo leaves out is none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declared {
    /// The operator's name.
    pub operator: Option<String>,
    /// The hosting provider.
    pub host: Option<String>,
    /// The country, two capital letters.
    pub country: Option<String>,
}

impl Declared {
    /// Whether all three fields were declared.
    pub fn complete(&self) -> bool {
        self.operator.is_some() && self.host.is_some() && self.country.is_some()
    }
}

/// The code point ranges of the Unicode general categories Cc, Cf, Zl, Zp and Zs, from the
/// character database; the ranges are the same in versions 15.0 and 15.1, the version the
/// specification names (PROVISIONAL (declaration-unicode)).
const REFUSED: [(u32, u32); 25] = [
    (0x0000, 0x0020),
    (0x007F, 0x00A0),
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x1680, 0x1680),
    (0x180E, 0x180E),
    (0x2000, 0x200F),
    (0x2028, 0x202F),
    (0x205F, 0x2064),
    (0x2066, 0x206F),
    (0x3000, 0x3000),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// Whether a value may hold the character: not of the categories above, but for U+0020.
fn allowed(character: char) -> bool {
    let code = u32::from(character);
    code == 0x20
        || !REFUSED
            .iter()
            .any(|&(first, last)| (first..=last).contains(&code))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// The value of `raw` percent-decoded and judged; none when it breaks a rule of the values.
fn value_of(raw: &str, name: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut at = 0_usize;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let high = hex_value(*bytes.get(at.checked_add(1)?)?)?;
            let low = hex_value(*bytes.get(at.checked_add(2)?)?)?;
            decoded.push(high.checked_mul(16)?.checked_add(low)?);
            at = at.checked_add(3)?;
        } else if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            decoded.push(byte);
            at = at.checked_add(1)?;
        } else {
            return None;
        }
    }
    if decoded.is_empty() || decoded.len() > VALUE_MAX_BYTES {
        return None;
    }
    let text = String::from_utf8(decoded).ok()?;
    if !text.chars().all(allowed) || text.starts_with(' ') || text.ends_with(' ') {
        return None;
    }
    if name == "country" && !(text.len() == 2 && text.bytes().all(|b| b.is_ascii_uppercase())) {
        return None;
    }
    Some(text)
}

/// The declaration a memo makes, or none when the memo is unparsed (it breaks the grammar, repeats
/// a field, names another field, or has a value that breaks the rules).
pub fn parse(memo: &str) -> Option<Declared> {
    if !memo.is_ascii() || memo.len() > MEMO_MAX_BYTES {
        return None;
    }
    let rest = memo.strip_prefix(PREFIX)?;
    let mut declared = Declared::default();
    if rest.is_empty() {
        return Some(declared);
    }
    for part in rest.strip_prefix(' ')?.split(' ') {
        let (name, raw) = part.split_once('=')?;
        let slot = match name {
            "operator" => &mut declared.operator,
            "host" => &mut declared.host,
            "country" => &mut declared.country,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(value_of(raw, name)?);
    }
    Some(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(memo: &str) -> Declared {
        parse(memo).unwrap_or_else(|| panic!("unparsed: {memo}"))
    }

    #[test]
    fn the_examples_of_the_specification() {
        let full =
            parsed("iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE");
        assert_eq!(full.operator.as_deref(), Some("Example Operator"));
        assert_eq!(full.host.as_deref(), Some("Example Hosting"));
        assert_eq!(full.country.as_deref(), Some("DE"));
        assert!(full.complete());
        let partial = parsed("iceroot:decl:v1 country=DE");
        assert_eq!(partial.country.as_deref(), Some("DE"));
        assert!(!partial.complete());
        assert_eq!(parsed("iceroot:decl:v1"), Declared::default());
        assert_eq!(
            parsed("iceroot:decl:v1 operator=A%20B").operator.as_deref(),
            Some("A B")
        );
        for memo in [
            "iceroot:decl:v1 country=de",
            "iceroot:decl:v1 operator=A operator=B",
            "iceroot:decl:v1 operator=A,B",
            "iceroot:decl:v1 operator=%C2%A0x",
            "iceroot:decl:v1 operator=%0A",
            "iceroot:decl:v1 operator=%20",
            "iceroot:decl:v1 operator=A%20",
            "iceroot:decl:v1 operator=%E2%80%AE",
            "iceroot:decl:v2 operator=A",
            "iceroot:decl:v1 ",
            "iceroot:decl:v1  operator=A",
            "iceroot:decl:v1 other=A",
            "iceroot:decl:v1 operator=",
            "iceroot:decl:v1 operator=%4",
            "",
        ] {
            assert_eq!(parse(memo), None, "{memo}");
        }
    }

    #[test]
    fn a_value_is_bounded_in_bytes_and_a_memo_in_bytes() {
        let longest = format!("iceroot:decl:v1 operator={}", "a".repeat(64));
        assert!(parse(&longest).is_some());
        let over = format!("iceroot:decl:v1 operator={}", "a".repeat(65));
        assert_eq!(parse(&over), None);
        let two_bytes = format!("iceroot:decl:v1 operator={}", "%C3%A9".repeat(32));
        assert!(parse(&two_bytes).is_some());
        let too_long = format!(
            "iceroot:decl:v1 operator={} host={} country=DE",
            "%61".repeat(64),
            "%62".repeat(64)
        );
        assert!(too_long.len() > MEMO_MAX_BYTES);
        assert_eq!(parse(&too_long), None);
    }

    #[test]
    fn a_value_must_be_well_formed_utf_8() {
        assert!(parse("iceroot:decl:v1 operator=%C3%A9").is_some());
        assert_eq!(parse("iceroot:decl:v1 operator=%C3"), None);
        assert_eq!(parse("iceroot:decl:v1 operator=%FF"), None);
    }
}
