//! Names: syntax only (`docs/spec/primitives.md`, "Name"). The reserved names and the banned
//! words are rules of `names.md`, applied by the crypto crate's validation.
//!
//! A name is 1 to 20 bytes, each a lower case ASCII letter `a` to `z`, encoded as `u8 len ||
//! bytes`.

use crate::errors::NameError;

/// The longest name.
pub const NAME_MAX_LEN: usize = 20;

/// A name of valid syntax.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(String);

impl Name {
    /// The name made of `bytes`: 1 to 20 bytes, each `a` to `z`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Name, NameError> {
        if !(1..=NAME_MAX_LEN).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_lowercase) {
            return Err(NameError::BadName);
        }
        // Lower case ASCII letters are valid UTF-8.
        Ok(Name(String::from_utf8_lossy(bytes).into_owned()))
    }

    /// The name written as `text`.
    pub fn new(text: &str) -> Result<Name, NameError> {
        Name::from_bytes(text.as_bytes())
    }

    /// The name's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// `u8 len || bytes`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.0.len());
        // At most 20 bytes, checked when the name was made.
        out.push(u8::try_from(self.0.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(self.0.as_bytes());
        out
    }

    /// The name at the start of `bytes`, and the bytes after it. A length of 0 or above 20, a
    /// byte outside `a` to `z`, or bytes that end before the name does are [`NameError::BadName`].
    pub fn decode(bytes: &[u8]) -> Result<(Name, &[u8]), NameError> {
        let (&len, rest) = bytes.split_first().ok_or(NameError::BadName)?;
        let (name, rest) = rest
            .split_at_checked(usize::from(len))
            .ok_or(NameError::BadName)?;
        Ok((Name::from_bytes(name)?, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_specified_names() {
        for good in ["a", "alice", "abcdefghijklmnopqrst", "zzzzzzzzzzzzzzzzzzzz"] {
            assert_eq!(Name::new(good).unwrap().as_str(), good);
        }
        for bad in [
            "",
            "abcdefghijklmnopqrstu",
            "Alice",
            "alice1",
            "al-ice",
            "al ice",
            "a\u{e9}",
            "a`b",
            "a{b",
            "a@b",
            "a[b",
        ] {
            assert_eq!(Name::new(bad), Err(NameError::BadName), "{bad:?}");
        }
        assert_eq!(NameError::BadName.code(), "bad_name");
    }

    #[test]
    fn the_encoding_is_a_length_byte_and_the_letters() {
        let name = Name::new("alice").unwrap();
        assert_eq!(name.encode(), b"\x05alice");
        let mut wire = name.encode();
        wire.extend_from_slice(b"rest");
        let (decoded, rest) = Name::decode(&wire).unwrap();
        assert_eq!((decoded, rest), (name, b"rest".as_slice()));
        for bad in [
            b"".as_slice(),
            b"\x00",
            b"\x15abcdefghijklmnopqrstu",
            b"\x05alic",
            b"\x03a1c",
        ] {
            assert_eq!(Name::decode(bad), Err(NameError::BadName), "{bad:?}");
        }
    }
}
