//! `proptest` strategies for sequences of operations on a small network: blocks of 1 to 60 steps over
//! 1 to 5 blocks (the sizes of the plan), drawn over a fixed set of accounts and validators.
//!
//! A step names what a sender does, not the bytes of a transaction: the oracle builds the transaction
//! with the nonce, the keys and the fee floor that the state at that point asks for, so that every step
//! is a valid operation at the state it meets. A step that the rules refuse at that point (a name that
//! is taken, a balance that is too small, a key already in use) is an ordinary refusal: the oracle
//! leaves it out of the block and reports its code. Nothing here makes or alters a signature.

use proptest::prelude::*;
use serde_json::{Value, json};

use crate::id_values::name_bytes;

/// The plain accounts of the network (indexes `0..ACCOUNTS`); the validators' accounts follow.
pub const ACCOUNTS: u8 = 6;

/// One step of a sequence.
#[derive(Debug, Clone)]
pub enum Step {
    /// A transfer of ROOT between two accounts.
    Transfer {
        /// The sender.
        from: u8,
        /// The recipient.
        to: u8,
        /// The amount in base units.
        amount: u128,
    },
    /// A burn of ROOT.
    Burn {
        /// The sender.
        from: u8,
        /// The amount in base units.
        amount: u128,
    },
    /// A name registration.
    Name {
        /// The sender.
        from: u8,
        /// The name.
        name: Vec<u8>,
    },
    /// A vote for validators by index, with basis points.
    Vote {
        /// The sender.
        from: u8,
        /// Validator index and points.
        picks: Vec<(u8, u16)>,
    },
    /// A validator registration.
    Validator {
        /// The sender.
        from: u8,
        /// The validator's name.
        name: Vec<u8>,
    },
    /// A replacement of a validator's consensus or node key.
    Update {
        /// The validator's account.
        from: u8,
        /// Whether it is the consensus key (otherwise the node key).
        consensus: bool,
    },
    /// A resignation.
    Resign {
        /// The validator's account.
        from: u8,
        /// The kind: 0, 1 or 2.
        kind: u8,
    },
    /// A second key.
    SecondKey {
        /// The sender.
        from: u8,
    },
    /// A replacement of the account key.
    Rotate {
        /// The sender.
        from: u8,
    },
    /// A conversion to a multisig account over fresh keys.
    Multisig {
        /// The sender.
        from: u8,
        /// The number of member keys (2 to 5).
        keys: u8,
        /// The signatures needed (1 to `keys`).
        threshold: u8,
    },
    /// A validator's declaration of its share terms.
    Share {
        /// The validator's account.
        from: u8,
        /// The payout address, as an account index.
        to: u8,
        /// The share in basis points.
        share_bp: u16,
        /// The days the terms hold (1 or 7 are the listed periods).
        days: u8,
    },
}

impl Step {
    /// The step as the oracle's `sequence` operation reads it.
    pub fn json(&self) -> Value {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        match self {
            Step::Transfer { from, to, amount } => {
                json!({"kind": "transfer", "from": from, "to": to, "amount": amount.to_string()})
            }
            Step::Burn { from, amount } => {
                json!({"kind": "burn", "from": from, "amount": amount.to_string()})
            }
            Step::Name { from, name } => json!({"kind": "name", "from": from, "name": hex(name)}),
            Step::Vote { from, picks } => json!({"kind": "vote", "from": from, "picks": picks}),
            Step::Validator { from, name } => {
                json!({"kind": "validator", "from": from, "name": hex(name)})
            }
            Step::Update { from, consensus } => json!({
                "kind": "update", "from": from,
                "role": if *consensus { "consensus" } else { "node" },
            }),
            Step::Resign { from, kind } => json!({"kind": "resign", "from": from, "resign": kind}),
            Step::SecondKey { from } => json!({"kind": "second_key", "from": from}),
            Step::Rotate { from } => json!({"kind": "rotate", "from": from}),
            Step::Multisig {
                from,
                keys,
                threshold,
            } => {
                json!({"kind": "multisig", "from": from, "keys": keys, "threshold": threshold})
            }
            Step::Share {
                from,
                to,
                share_bp,
                days,
            } => json!({
                "kind": "share", "from": from, "to": to, "share_bp": share_bp, "days": days,
            }),
        }
    }
}

/// A scenario: the network's seats and the blocks' steps.
#[derive(Debug, Clone)]
pub struct Scenario {
    /// The number of genesis validators (and of seats).
    pub seats: u8,
    /// The steps of each block, in order.
    pub blocks: Vec<Vec<Step>>,
}

impl Scenario {
    /// The arguments of the oracle's `sequence` operation.
    pub fn args(&self) -> Value {
        json!({
            "seats": self.seats,
            "blocks": self.blocks.iter()
                .map(|block| block.iter().map(Step::json).collect::<Vec<_>>())
                .collect::<Vec<_>>(),
        })
    }

    /// The number of steps in all.
    pub fn steps(&self) -> usize {
        self.blocks.iter().map(Vec::len).sum()
    }
}

const ONE: u128 = 1_000_000_000_000_000_000;

fn amounts() -> impl Strategy<Value = u128> {
    prop_oneof![
        4 => (1u128..=50).prop_map(|n| n * ONE),
        2 => (1u128..=1_000_000).prop_map(|n| n * 1_000_000_000_000),
        1 => Just(0u128),
        1 => (1u128..=2_000).prop_map(|n| n * ONE),
        1 => 1u128..=u128::MAX,
    ]
}

fn step(seats: u8) -> impl Strategy<Value = Step> {
    let everyone = 0..(ACCOUNTS + seats);
    let plain = 0..ACCOUNTS;
    let validators = ACCOUNTS..(ACCOUNTS + seats);
    let validators2 = validators.clone();
    prop_oneof![
        6 => (everyone.clone(), everyone.clone(), amounts())
            .prop_map(|(from, to, amount)| Step::Transfer { from, to, amount }),
        2 => (everyone.clone(), amounts()).prop_map(|(from, amount)| Step::Burn { from, amount }),
        3 => (everyone.clone(), prop_oneof![3 => "[a-z]{1,10}".prop_map(String::into_bytes), 1 => name_bytes()])
            .prop_map(|(from, name)| Step::Name { from, name }),
        3 => (plain.clone(), vote_picks(seats)).prop_map(|(from, picks)| Step::Vote { from, picks }),
        2 => (plain.clone(), "[a-z]{1,10}".prop_map(String::into_bytes))
            .prop_map(|(from, name)| Step::Validator { from, name }),
        2 => (validators.clone(), any::<bool>()).prop_map(|(from, consensus)| Step::Update { from, consensus }),
        1 => (validators, 0u8..=2).prop_map(|(from, kind)| Step::Resign { from, kind }),
        1 => everyone.clone().prop_map(|from| Step::SecondKey { from }),
        1 => everyone.clone().prop_map(|from| Step::Rotate { from }),
        1 => (everyone.clone(), 2u8..=5).prop_flat_map(|(from, keys)| {
            (1..=keys).prop_map(move |threshold| Step::Multisig { from, keys, threshold })
        }),
        2 => (validators2, everyone, 0u16..=10_000, prop_oneof![4 => Just(1u8), 4 => Just(7u8), 1 => 0u8..=90])
            .prop_map(|(from, to, share_bp, days)| Step::Share { from, to, share_bp, days }),
    ]
}

/// Picks of validators with points that sum to 10,000, or an empty vote (a withdrawal).
fn vote_picks(seats: u8) -> impl Strategy<Value = Vec<(u8, u16)>> {
    prop_oneof![
        1 => Just(Vec::new()),
        4 => proptest::sample::subsequence((0..seats).collect::<Vec<_>>(), 1..=usize::from(seats)).prop_flat_map(|chosen| {
            let n = chosen.len();
            proptest::collection::vec(1u16..=100, n..=n).prop_map(move |weights| {
                let total: u32 = weights.iter().map(|w| u32::from(*w)).sum();
                let mut points: Vec<u16> = weights
                    .iter()
                    .map(|w| u16::try_from(u32::from(*w) * 10_000 / total).unwrap_or(1).max(1))
                    .collect();
                let sum: u32 = points.iter().map(|p| u32::from(*p)).sum();
                if let Some(last) = points.last_mut() {
                    *last = u16::try_from(u32::from(*last) + 10_000 - sum.min(10_000)).unwrap_or(*last);
                }
                chosen.iter().copied().zip(points).collect()
            })
        }),
    ]
}

/// Scenarios of 1 to 5 blocks of 0 to 60 steps (the blocks near the top size are rare).
pub fn scenarios() -> impl Strategy<Value = Scenario> {
    (3u8..=6).prop_flat_map(|seats| {
        let block = prop_oneof![
            6 => proptest::collection::vec(step(seats), 0..=8),
            2 => proptest::collection::vec(step(seats), 0..=24),
            1 => proptest::collection::vec(step(seats), 25..=60),
        ];
        proptest::collection::vec(block, 1..=5).prop_map(move |blocks| Scenario { seats, blocks })
    })
}
