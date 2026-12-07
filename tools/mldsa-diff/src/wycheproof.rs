//! The Wycheproof ML-DSA-65 verification vectors.

use std::path::Path;

use crate::impls::{Key, Sig};

pub struct Vector {
    pub id: u64,
    pub key: Key,
    pub message: Vec<u8>,
    pub signature: Sig,
    pub valid: bool,
}

/// What the committed file holds: the tests (210 in 25 groups) with an empty context and a key and
/// signature of the right sizes are used (196); the rest (14) are left out. A different total
/// means the file is not the one the harness was written against.
pub const EXPECTED_USABLE: usize = 196;
pub const EXPECTED_SKIPPED: usize = 14;

/// What was read from the file.
pub struct Loaded {
    /// Vectors with an empty context and a key and signature of the right sizes.
    pub usable: Vec<Vector>,
    /// Vectors left out: a context, or a wrong size.
    pub skipped: usize,
}

/// The bytes of the hex `text`; a character that is not hex, or an odd length, is an error rather
/// than a shorter input (which would be counted as a left-out vector).
fn decode(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(format!("not hex: {text:.40}"));
    }
    (0..text.len() / 2)
        .map(|i| {
            u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
                .map_err(|_| format!("not hex: {text:.40}"))
        })
        .collect()
}

pub fn load(dir: &Path) -> Result<Loaded, String> {
    let path = dir.join("wycheproof/mldsa_65_verify_test.json");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let json: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let mut usable = Vec::new();
    let mut skipped = 0;
    for group in json["testGroups"].as_array().ok_or("no testGroups")? {
        let key = decode(
            group["publicKey"]
                .as_str()
                .ok_or("a group without a publicKey")?,
        )?;
        for test in group["tests"].as_array().ok_or("no tests")? {
            let context = test["ctx"].as_str().unwrap_or("");
            let signature = decode(test["sig"].as_str().ok_or("a test without a sig")?)?;
            let (Ok(key), Ok(signature)) = (
                Key::try_from(key.as_slice()),
                Sig::try_from(signature.as_slice()),
            ) else {
                skipped += 1;
                continue;
            };
            if !context.is_empty() {
                skipped += 1;
                continue;
            }
            usable.push(Vector {
                id: test["tcId"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .or(test["tcId"].as_u64())
                    .unwrap_or(0),
                key,
                message: decode(test["msg"].as_str().ok_or("a test without a msg")?)?,
                signature,
                valid: test["result"].as_str() == Some("valid"),
            });
        }
    }
    Ok(Loaded { usable, skipped })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_that_is_not_hex_is_an_error_not_a_shorter_input() {
        assert_eq!(decode("0aff"), Ok(vec![0x0a, 0xff]));
        assert_eq!(decode(""), Ok(Vec::new()));
        for bad in ["0g", "abc", "zz", "0a ff", "\u{e9}\u{e9}"] {
            assert!(decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_committed_file_holds_the_counts_the_harness_expects() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/primitives/vectors");
        let loaded = load(&dir).unwrap();
        assert_eq!(
            (loaded.usable.len(), loaded.skipped),
            (EXPECTED_USABLE, EXPECTED_SKIPPED)
        );
    }
}
