//! Both chains in one form (plan 6.5, "What is compared").
//!
//! Validators are keyed by genesis position, accounts by their role in the scenario, amounts are in
//! the chain's own base unit (the previous release's 8 decimals, this release's 18; the comparison
//! applies the mapping). A [`Chain`] holds what was read at the heights that were asked for and the
//! per-round rows between round ends.

use std::collections::BTreeMap;

use serde_json::Value;

/// A validator's status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Producing.
    Active,
    /// Resigned for now.
    Temporary,
    /// Resigned for good.
    Permanent,
    /// A status the reading does not know how to map (kept as text, never guessed).
    Unknown(String),
}

impl Status {
    /// This release's status byte: 0 active, 1 resigned temporarily, 2 resigned permanently.
    pub fn from_id(code: u64) -> Status {
        match code {
            0 => Status::Active,
            1 => Status::Temporary,
            2 => Status::Permanent,
            other => Status::Unknown(other.to_string()),
        }
    }

    /// The previous release's `rs` field of its state digest: absent is active; the values are the
    /// resignation types it writes (0 a temporary resignation, 1 a permanent one, 2 the end of a
    /// temporary one, which is active again).
    pub fn from_pq(value: &Value) -> Status {
        match value {
            Value::Null => Status::Active,
            Value::Number(n) if n.as_u64() == Some(0) => Status::Temporary,
            Value::Number(n) if n.as_u64() == Some(1) => Status::Permanent,
            Value::Number(n) if n.as_u64() == Some(2) => Status::Active,
            other => Status::Unknown(other.to_string()),
        }
    }
}

/// An account at a height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// The ROOT balance.
    pub balance: u128,
    /// The nonce.
    pub nonce: u64,
}

/// A genesis validator at a height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validator {
    /// The vote weight.
    pub weight: u128,
    /// The rank among the seated, from 1.
    pub rank: Option<u32>,
    /// The status.
    pub status: Status,
    /// Blocks produced so far.
    pub produced: u64,
    /// The validator account's ROOT balance.
    pub balance: u128,
}

/// The state read at one height.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Height {
    /// The height.
    pub height: u32,
    /// The genesis validators by position.
    pub validators: BTreeMap<u32, Validator>,
    /// The scenario's accounts by role.
    pub accounts: BTreeMap<String, Account>,
    /// Everything burned since genesis (fees and burns), in the chain's unit; `None` when unknown.
    pub burned: Option<u128>,
    /// The seated validators in rank order (by position) of the round the state is in.
    pub seated: Option<Vec<u32>>,
    /// The round number the state is in.
    pub round: Option<u32>,
    /// The positions that missed the slots before the last block.
    pub missed: Vec<u32>,
}

/// One round's row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Round {
    /// The round number on its own chain.
    pub round: u32,
    /// Rewards earned per validator position.
    pub rewards: BTreeMap<u32, u128>,
    /// Donations made per validator position.
    pub donations: BTreeMap<u32, u128>,
    /// Blocks produced per position.
    pub produced: BTreeMap<u32, u64>,
    /// The members in rank order, when known.
    pub members: Option<Vec<u32>>,
    /// The members' vote weights at the round's start.
    pub weights: BTreeMap<u32, u128>,
    /// Whether the missed slots below were read at every height of the round.
    pub missed_from_every_height: bool,
    /// Slots missed per position.
    pub missed: BTreeMap<u32, u64>,
}

/// A chain as read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chain {
    /// The last height.
    pub tip: u32,
    /// Transactions in the chain.
    pub transactions: u64,
    /// The heights that were read.
    pub heights: BTreeMap<u32, Height>,
    /// The round rows.
    pub rounds: Vec<Round>,
    /// The scenario's roles with their addresses (text of the chain's own form).
    pub addresses: BTreeMap<String, String>,
    /// The first height free for intents (previous release only).
    pub first_free: Option<u32>,
    /// The chain digest, in the chain's own form.
    pub digest: Option<String>,
}

impl Chain {
    /// The row of a round, if it was read.
    pub fn round(&self, number: u32) -> Option<&Round> {
        self.rounds.iter().find(|r| r.round == number)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn statuses_read_from_both_forms_and_keep_what_they_do_not_know() {
        assert_eq!(Status::from_id(0), Status::Active);
        assert_eq!(Status::from_id(2), Status::Permanent);
        assert_eq!(Status::from_id(7), Status::Unknown("7".into()));
        assert_eq!(Status::from_pq(&json!(null)), Status::Active);
        assert_eq!(Status::from_pq(&json!(0)), Status::Temporary);
        assert_eq!(Status::from_pq(&json!(1)), Status::Permanent);
        assert_eq!(Status::from_pq(&json!(2)), Status::Active);
        assert_eq!(
            Status::from_pq(&json!("x")),
            Status::Unknown("\"x\"".into())
        );
    }
}
