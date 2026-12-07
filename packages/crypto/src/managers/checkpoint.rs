//! The release checkpoint, `checkpoint.json` (`docs/finality.md` section 14.1): a block that was
//! final when the release was built, which a node's chain must carry at its height.
//!
//! ```json
//! { "height": 120000, "blockId": "<64 lowercase hex>", "finalizedHeight": 120037 }
//! ```
//!
//! The file is optional: without it the release has no checkpoint for the network. It is read
//! strictly, in the refusal order of the other configuration files: the text must be JSON whose
//! top level is an object (`bad_json`); the keys in file order, the first one not in the list
//! giving `unknown_key`; a missing `height`, `blockId` or `finalizedHeight`, in that order
//! (`missing_key`); then the values in that order (`bad_value`): `height` an integer from 2 to
//! 2^32 - 1 (height 1 is the pinned genesis block), `blockId` 64 lowercase hexadecimal digits,
//! `finalizedHeight` an integer from `height` to 2^32 - 1 (the block was final at build time).
//!
//! The checkpoint is an assertion about a chain, never a starting state; it is not part of the
//! network's fingerprint or of any milestone.

use serde_json::Value;

use crate::blocks::BlockId;
use crate::errors::{ConfigCode, ConfigError, bad};
use crate::managers::network::hash_hex;

/// The file's name, beside the network's other crypto files.
pub const CHECKPOINT_FILE: &str = "checkpoint.json";

/// The keys of the file, in the order a missing key and the values are checked.
const KEYS: [&str; 3] = ["height", "blockId", "finalizedHeight"];

/// The release checkpoint of a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// The height of the block, at least 2.
    pub height: u32,
    /// The id of the block at `height`.
    pub block_id: BlockId,
    /// The finalized height when the release was built, at or above `height`.
    pub finalized_height: u32,
}

/// A JSON integer (a boolean or a fraction is not one) from `lo` to `u32::MAX`.
fn height(value: &Value, lo: u32, key: &str) -> Result<u32, ConfigError> {
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .filter(|number| *number >= lo)
        .ok_or_else(|| bad(key, &format!("an integer from {lo} to 4294967295")))
}

impl Checkpoint {
    /// Read `checkpoint.json`, strictly (the order of the module's description).
    pub fn load(text: &str) -> Result<Checkpoint, ConfigError> {
        let value: Value = serde_json::from_str(text)
            .map_err(|error| ConfigError::new(ConfigCode::BadJson, error.to_string()))?;
        let Value::Object(file) = value else {
            return Err(ConfigError::new(ConfigCode::BadJson, "an object"));
        };
        if let Some(key) = file.keys().find(|key| !KEYS.contains(&key.as_str())) {
            return Err(ConfigError::new(ConfigCode::UnknownKey, key.clone()));
        }
        if let Some(key) = KEYS.into_iter().find(|key| !file.contains_key(*key)) {
            return Err(ConfigError::new(ConfigCode::MissingKey, key));
        }
        let field = |key: &str| file.get(key).unwrap_or(&Value::Null);
        let at = height(field("height"), 2, "height")?;
        let block_id = field("blockId")
            .as_str()
            .and_then(hash_hex)
            .ok_or_else(|| bad("blockId", "64 lowercase hexadecimal digits"))?;
        let finalized_height = height(field("finalizedHeight"), at, "finalizedHeight")?;
        Ok(Checkpoint {
            height: at,
            block_id: BlockId::from_bytes(block_id),
            finalized_height,
        })
    }

    /// The verdict on a chain whose block at the checkpoint's height has the id `at_height`:
    /// `Some(true)` when it is the checkpoint's block, `Some(false)` when it is another (fatal for
    /// the node), `None` when the chain does not reach the height yet.
    pub fn check(&self, at_height: Option<BlockId>) -> Option<bool> {
        at_height.map(|id| id == self.block_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn code(text: &str) -> (&'static str, String) {
        let error = Checkpoint::load(text).expect_err("a refusal");
        (error.code.as_str(), error.detail)
    }

    #[test]
    fn a_good_file_reads() {
        let text = format!(r#"{{"height": 120000, "blockId": "{ID}", "finalizedHeight": 120037}}"#);
        let checkpoint = Checkpoint::load(&text).expect("a checkpoint");
        let mut bytes = [0_u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef][index % 8];
        }
        assert_eq!(
            checkpoint,
            Checkpoint {
                height: 120_000,
                block_id: BlockId::from_bytes(bytes),
                finalized_height: 120_037,
            }
        );
        // The bounds: height 2, a finalized height equal to the height, the largest u32, and the
        // keys in another order.
        let low = format!(r#"{{"finalizedHeight": 2, "blockId": "{ID}", "height": 2}}"#);
        assert_eq!(
            Checkpoint::load(&low).map(|c| (c.height, c.finalized_height)),
            Ok((2, 2))
        );
        let top = format!(
            r#"{{"height": 4294967295, "blockId": "{ID}", "finalizedHeight": 4294967295}}"#
        );
        assert_eq!(Checkpoint::load(&top).map(|c| c.height), Ok(u32::MAX));
    }

    /// The refusals of well-formed JSON objects with legal value types, in the order of the
    /// reader: an unknown key, the missing keys, then each value out of its rule.
    #[test]
    fn each_refusal_in_its_order() {
        let file = |height: u32, id: &str, finalized: u32| {
            format!(r#"{{"height": {height}, "blockId": "{id}", "finalizedHeight": {finalized}}}"#)
        };
        // An unknown key comes before a missing one and before any value.
        let unknown = format!(r#"{{"height": 1, "blockId": "{ID}", "network": "devnet"}}"#);
        assert_eq!(code(&unknown), ("unknown_key", "network".to_owned()));
        // Missing keys, in the order height, blockId, finalizedHeight, before any value.
        assert_eq!(code("{}"), ("missing_key", "height".to_owned()));
        assert_eq!(
            code(r#"{"finalizedHeight": 1, "height": 1}"#),
            ("missing_key", "blockId".to_owned())
        );
        assert_eq!(
            code(&format!(r#"{{"height": 1, "blockId": "{ID}"}}"#)),
            ("missing_key", "finalizedHeight".to_owned())
        );
        // The values in the order height, blockId, finalizedHeight.
        let value = |text: &str| {
            let (code, detail) = code(text);
            assert_eq!(code, "bad_value", "{text}");
            detail.split(':').next().unwrap_or_default().to_owned()
        };
        let upper = ID.to_uppercase();
        assert_eq!(value(&file(1, &upper, 0)), "height");
        assert_eq!(value(&file(10, &upper, 9)), "blockId");
        assert_eq!(value(&file(10, ID, 9)), "finalizedHeight");
    }

    #[test]
    fn the_verdict_on_a_chain() {
        let checkpoint = Checkpoint {
            height: 10,
            block_id: BlockId::from_bytes([7; 32]),
            finalized_height: 40,
        };
        assert_eq!(checkpoint.check(None), None);
        assert_eq!(
            checkpoint.check(Some(BlockId::from_bytes([7; 32]))),
            Some(true)
        );
        assert_eq!(
            checkpoint.check(Some(BlockId::from_bytes([8; 32]))),
            Some(false)
        );
    }
}
