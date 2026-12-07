//! The recovery record of a milestone entry (`docs/finality.md` section 14.2; the key
//! `finality.recovery` of `milestones.json`): its strict reader, its canonical text and the hash a
//! release publishes with it.
//!
//! The record is the object
//!
//! ```text
//! { "round": R, "setId": S, "anchor": { "height": H, "blockId": "<64 hex>" },
//!   "validators": [ "<64 hex>", ... ] }
//! ```
//!
//! with exactly these members: `round` from 2 to 2^32 - 1 (round 1 is the genesis round, whose
//! opener is never applied as a block), `setId` from 1 to 2^32 - 1, `anchor.height` from 1 to
//! 2^32 - 2, the block id and every validator 64 lowercase hexadecimal digits, and exactly `N`
//! validators (the seats of the chain, the first entry's `activeValidators`) in strictly ascending
//! bytewise order. Anything else is `bad_value`, naming the member.
//!
//! The canonical text is the record with its keys sorted bytewise at every level and no
//! whitespace, the form the entry's fingerprint holds (`docs/spec/config.md`, Fingerprint). The
//! hash is `TH("heartwood/recovery/v1", u64 chain_id || [32] genesis_hash || u32 round || u32
//! set_id || u32 anchor_height || [32] anchor_id || N x [32] validator)`.

use serde_json::{Map, Value};

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::{Address, hex};

use crate::blocks::BlockId;
use crate::errors::{ConfigCode, ConfigError};
use crate::managers::network::hash_hex;

/// The milestone key of the record.
pub const KEY: &str = "finality.recovery";

/// The members of the record, in the order they are checked.
const MEMBERS: [&str; 4] = ["round", "setId", "anchor", "validators"];

/// The members of the record's anchor, in the order they are checked.
const ANCHOR_MEMBERS: [&str; 2] = ["height", "blockId"];

/// The highest anchor height: a block above it must exist for the record to be applied.
const ANCHOR_MAX: u32 = u32::MAX - 1;

/// A recovery record, as a release's milestone entry carries it. Every value of this type holds
/// the ranges and the shape of the module documentation for the seats it was read with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    round: u32,
    set_id: u32,
    anchor_height: u32,
    anchor_id: BlockId,
    validators: Vec<Address>,
}

/// Whether `validators` has the record's shape for `seats` seats: exactly `seats` accounts in
/// strictly ascending bytewise order (so no account twice).
pub fn validators_in_shape(validators: &[Address], seats: u32) -> bool {
    u32::try_from(validators.len()) == Ok(seats)
        && validators.windows(2).all(|pair| match pair {
            [a, b] => a.as_bytes() < b.as_bytes(),
            _ => true,
        })
}

fn bad(member: &str, detail: &str) -> ConfigError {
    let path = if member.is_empty() {
        KEY.to_owned()
    } else {
        format!("{KEY}.{member}")
    };
    ConfigError::new(ConfigCode::BadValue, format!("{path}: {detail}"))
}

/// The object `value` with exactly the members `members`.
fn exactly<'a>(
    value: &'a Value,
    members: &[&str],
    path: &str,
) -> Result<&'a Map<String, Value>, ConfigError> {
    value
        .as_object()
        .filter(|map| map.len() == members.len() && members.iter().all(|m| map.contains_key(*m)))
        .ok_or_else(|| {
            bad(
                path,
                &format!("an object with exactly {}", members.join(", ")),
            )
        })
}

/// `number` when it lies from `lo` to `hi`.
fn within(number: u32, lo: u32, hi: u32, member: &str) -> Result<u32, ConfigError> {
    if (lo..=hi).contains(&number) {
        Ok(number)
    } else {
        Err(bad(member, &format!("an integer from {lo} to {hi}")))
    }
}

/// A JSON integer (never a boolean, a text or a fraction) from `lo` to `hi`.
fn integer(value: Option<&Value>, lo: u32, hi: u32, member: &str) -> Result<u32, ConfigError> {
    let number = (value.and_then(Value::as_u64))
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| bad(member, &format!("an integer from {lo} to {hi}")))?;
    within(number, lo, hi, member)
}

/// 64 lowercase hexadecimal digits.
fn bytes32(value: Option<&Value>, member: &str) -> Result<[u8; 32], ConfigError> {
    let refused = || bad(member, "64 lowercase hexadecimal digits");
    let text = value.and_then(Value::as_str).ok_or_else(refused)?;
    hash_hex(text).ok_or_else(refused)
}

impl Recovery {
    /// The record of these values for a chain of `seats` seats, refused (`bad_value`, naming the
    /// member) when a value is out of its range or the validators are not in shape.
    pub fn new(
        round: u32,
        set_id: u32,
        anchor_height: u32,
        anchor_id: BlockId,
        validators: Vec<Address>,
        seats: u32,
    ) -> Result<Recovery, ConfigError> {
        within(round, 2, u32::MAX, "round")?;
        within(set_id, 1, u32::MAX, "setId")?;
        within(anchor_height, 1, ANCHOR_MAX, "anchor.height")?;
        // A chain has at least one seat: a record of none would seat nobody.
        if seats == 0 || !validators_in_shape(&validators, seats) {
            return Err(bad(
                "validators",
                &format!("exactly {seats} accounts in strictly ascending order"),
            ));
        }
        Ok(Recovery {
            round,
            set_id,
            anchor_height,
            anchor_id,
            validators,
        })
    }

    /// Read the record from the value of the key `finality.recovery`, for a chain of `seats`
    /// seats. The members are checked in the order `round`, `setId`, `anchor` (its `height`, then
    /// its `blockId`), `validators`; the first problem is the refusal.
    pub fn from_value(value: &Value, seats: u32) -> Result<Recovery, ConfigError> {
        let record = exactly(value, &MEMBERS, "")?;
        let round = integer(record.get("round"), 2, u32::MAX, "round")?;
        let set_id = integer(record.get("setId"), 1, u32::MAX, "setId")?;
        let anchor = exactly(
            record.get("anchor").unwrap_or(&Value::Null),
            &ANCHOR_MEMBERS,
            "anchor",
        )?;
        let anchor_height = integer(anchor.get("height"), 1, ANCHOR_MAX, "anchor.height")?;
        let anchor_id = BlockId::from_bytes(bytes32(anchor.get("blockId"), "anchor.blockId")?);
        let list = (record.get("validators").and_then(Value::as_array))
            .ok_or_else(|| bad("validators", "a list"))?;
        let validators = (list.iter())
            .map(|item| bytes32(Some(item), "validators").map(Address::from_bytes))
            .collect::<Result<Vec<_>, _>>()?;
        Recovery::new(round, set_id, anchor_height, anchor_id, validators, seats)
    }

    /// Read the record from its JSON text (`bad_json` when the bytes are not JSON), for a chain
    /// of `seats` seats.
    pub fn decode(bytes: &[u8], seats: u32) -> Result<Recovery, ConfigError> {
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|failure| ConfigError::new(ConfigCode::BadJson, failure.to_string()))?;
        Recovery::from_value(&value, seats)
    }

    /// The record as a JSON value, its members in canonical form.
    pub fn to_value(&self) -> Value {
        let validators = (self.validators.iter())
            .map(|account| Value::String(hex::encode(account.as_bytes())))
            .collect();
        serde_json::json!({
            "round": self.round,
            "setId": self.set_id,
            "anchor": {
                "height": self.anchor_height,
                "blockId": hex::encode(self.anchor_id.as_bytes()),
            },
            "validators": Value::Array(validators),
        })
    }

    /// The canonical text of the record: its keys sorted bytewise at every level (`anchor`,
    /// `round`, `setId`, `validators`; `blockId`, `height`), no whitespace.
    pub fn encode(&self) -> String {
        let validators: Vec<String> = (self.validators.iter())
            .map(|account| format!("\"{}\"", hex::encode(account.as_bytes())))
            .collect();
        format!(
            "{{\"anchor\":{{\"blockId\":\"{}\",\"height\":{}}},\"round\":{},\"setId\":{},\"validators\":[{}]}}",
            hex::encode(self.anchor_id.as_bytes()),
            self.anchor_height,
            self.round,
            self.set_id,
            validators.join(","),
        )
    }

    /// The record's hash on the chain `chain_id` with the genesis hash `genesis_hash`, as the
    /// release publishes it.
    pub fn hash(&self, chain_id: u64, genesis_hash: &[u8; 32]) -> [u8; 32] {
        let mut body = Vec::with_capacity(self.validators.len().saturating_mul(32));
        for account in &self.validators {
            body.extend_from_slice(account.as_bytes());
        }
        tagged_hash(
            DomainTag::Recovery,
            &[
                &chain_id.to_le_bytes(),
                genesis_hash,
                &self.round.to_le_bytes(),
                &self.set_id.to_le_bytes(),
                &self.anchor_height.to_le_bytes(),
                self.anchor_id.as_bytes(),
                &body,
            ],
        )
    }

    /// The round at whose start the record becomes due.
    pub fn round(&self) -> u32 {
        self.round
    }

    /// The set sequence of the recovered set.
    pub fn set_id(&self) -> u32 {
        self.set_id
    }

    /// The height of the anchor block.
    pub fn anchor_height(&self) -> u32 {
        self.anchor_height
    }

    /// The id of the anchor block.
    pub fn anchor_id(&self) -> BlockId {
        self.anchor_id
    }

    /// The validators of the recovered set, in ascending bytewise order.
    pub fn validators(&self) -> &[Address] {
        &self.validators
    }
}
