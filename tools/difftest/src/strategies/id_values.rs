//! `proptest` strategies for the values of the property tests of the ID rules (fee floors, vote
//! bodies, names, the forging order, amount text). Every strategy draws values the rules can take:
//! a refusal is an ordinary outcome of some of them (a vote that does not sum to 10,000, a name with a
//! capital), and the oracle and the code under test must give the same one. Nothing here makes a
//! signature or a malformed frame.

use proptest::prelude::*;
use serde_json::{Value, json};

/// The inputs of the fee floor.
#[derive(Debug, Clone)]
pub struct FeeCase {
    /// The transaction's length in bytes.
    pub length: u64,
    /// The number of signatures (witness entries).
    pub signatures: u64,
    /// The free bytes per signature.
    pub allowance: u64,
    /// The surcharge of the operation, in bytes.
    pub addon: u128,
    /// The base rate.
    pub min_fee: u128,
}

impl FeeCase {
    /// The arguments of the oracle's `fee_floor` operation.
    pub fn args(&self) -> Value {
        json!({
            "length": self.length, "signatures": self.signatures, "allowance": self.allowance,
            "addon": self.addon.to_string(), "min_fee": self.min_fee.to_string(),
        })
    }
}

/// Around the edge where the allowance stops covering the length, at the figures of the current
/// milestone and at the extremes of `u128`.
pub fn fee_cases() -> impl Strategy<Value = FeeCase> {
    let allowance = prop_oneof![Just(3_000u64), Just(0u64), 0u64..8_000];
    let signatures = prop_oneof![4 => 1u64..=5, 1 => 0u64..=64];
    let addon = prop_oneof![
        3 => Just(0u128),
        3 => 0u128..=1_000_000,
        1 => Just(u128::MAX),
        1 => (u128::MAX - 3)..=u128::MAX,
        1 => any::<u128>(),
    ];
    let min_fee = prop_oneof![
        4 => Just(31_250_000_000_000u128),
        2 => Just(1u128),
        1 => Just(0u128),
        1 => 1u128..=u128::from(u64::MAX),
        1 => (u128::MAX / 2)..=u128::MAX,
    ];
    (allowance, signatures, addon, min_fee, 0u8..8, any::<u64>()).prop_flat_map(
        |(allowance, signatures, addon, min_fee, shape, wild)| {
            let free = allowance.saturating_mul(signatures);
            let length = match shape {
                0 => (free.saturating_sub(2)..=free.saturating_add(3)).boxed(),
                1 => (0u64..=40_000).boxed(),
                2 => Just(wild).boxed(),
                3 => Just(u64::MAX).boxed(),
                _ => (free..=free.saturating_add(33_000)).boxed(),
            };
            length.prop_map(move |length| FeeCase {
                length,
                signatures,
                allowance,
                addon,
                min_fee,
            })
        },
    )
}

/// A vote: entries of a name and basis points, the way a body carries them.
#[derive(Debug, Clone)]
pub struct VoteCase {
    /// The entries, in body order.
    pub entries: Vec<(Vec<u8>, u16)>,
}

impl VoteCase {
    /// The vote body bytes: the count, then per entry the name length, the name and the points.
    pub fn body(&self) -> Vec<u8> {
        let mut out = vec![u8::try_from(self.entries.len()).unwrap_or(u8::MAX)];
        for (name, points) in &self.entries {
            out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(name);
            out.extend_from_slice(&points.to_le_bytes());
        }
        out
    }

    /// The arguments of the oracle's `vote_body` operation, under these limits.
    pub fn args(&self, limits: &VoteLimits) -> Value {
        let entries: Vec<Value> = self
            .entries
            .iter()
            .map(|(name, points)| json!([hex(name), points]))
            .collect();
        json!({
            "entries": entries,
            "limits": {
                "min_entries": limits.min_entries, "max_entries": limits.max_entries,
                "max_bp": limits.max_bp, "max_content": limits.max_content,
            },
        })
    }
}

/// The limits a vote is read under (the milestone's `vote` keys).
#[derive(Debug, Clone, Copy)]
pub struct VoteLimits {
    /// The fewest entries of a vote that names validators.
    pub min_entries: usize,
    /// The most entries.
    pub max_entries: usize,
    /// The most basis points for one validator.
    pub max_bp: u16,
    /// The most bytes of a body.
    pub max_content: usize,
}

/// A name for a vote or a registration: mostly well formed, sometimes not (a capital, a digit, a
/// separator, empty, over 20 bytes).
pub fn name_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        12 => "[a-z]{1,20}".prop_map(String::into_bytes),
        4 => "[a-c]{1,4}".prop_map(String::into_bytes),
        1 => "[a-z]{1,6}[A-Z0-9 _.-]{1}[a-z]{0,6}".prop_map(String::into_bytes),
        1 => Just(Vec::new()),
        1 => "[a-z]{21,30}".prop_map(String::into_bytes),
        1 => proptest::collection::vec(any::<u8>(), 1..8),
    ]
}

/// Votes of 0 to 60 entries: sorted and summing to 10,000 (a valid vote), or random orders and
/// points, with sizes that reach the limit on the body.
pub fn vote_cases() -> impl Strategy<Value = VoteCase> {
    let valid = (20usize..=53).prop_flat_map(|n| {
        (
            proptest::collection::btree_set("[a-z]{1,20}", n..=n),
            proptest::collection::vec(1u16..=500, n..=n),
        )
            .prop_map(move |(names, mut points)| {
                // spread 10,000 over n entries, within 1 to 500 each, by moving the surplus around
                let total: i64 = points.iter().map(|p| i64::from(*p)).sum();
                let mut surplus = 10_000 - total;
                for _ in 0..64 {
                    for p in points.iter_mut() {
                        if surplus == 0 {
                            break;
                        }
                        let room = if surplus > 0 {
                            500 - i64::from(*p)
                        } else {
                            i64::from(*p) - 1
                        };
                        let step = surplus.abs().min(room) * surplus.signum();
                        *p = u16::try_from(i64::from(*p) + step).unwrap_or(*p);
                        surplus -= step;
                    }
                }
                VoteCase {
                    entries: names
                        .into_iter()
                        .map(String::into_bytes)
                        .zip(points)
                        .collect(),
                }
            })
    });
    let wild = proptest::collection::vec(
        (
            name_bytes(),
            prop_oneof![1u16..=500, 0u16..=1_000, any::<u16>()],
        ),
        0..=60,
    )
    .prop_map(|entries| VoteCase { entries });
    let sorted_wild =
        proptest::collection::btree_map("[a-z]{1,20}", 1u16..=500, 0..=60).prop_map(|m| VoteCase {
            entries: m.into_iter().map(|(n, p)| (n.into_bytes(), p)).collect(),
        });
    prop_oneof![3 => valid, 3 => wild, 3 => sorted_wild]
}

/// The eleven reserved names of list version 1 (`names.md`, section 3), refused only whole.
const RESERVED: [&str; 11] = [
    "admin",
    "support",
    "official",
    "team",
    "moderator",
    "security",
    "root",
    "validator",
    "system",
    "help",
    "staff",
];

/// The banned word roots of list version 1, read from the specification's own file.
fn banned_roots() -> Vec<String> {
    include_str!("../../../../docs/spec/banned-words-v1.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Names offered to a registration, with the words the rules look for: every reserved name bare
/// and inside longer names, every banned root bare and with letters around it, and the two
/// protected words of the substring rule.
pub fn registration_names() -> impl Strategy<Value = Vec<u8>> {
    let mut words: Vec<String> = RESERVED.iter().map(|word| (*word).to_owned()).collect();
    words.push("iceroot".to_owned());
    words.push("heartwood".to_owned());
    let roots = banned_roots();
    prop_oneof![
        5 => name_bytes(),
        2 => (
            "[a-z]{0,6}",
            proptest::sample::select(words.clone()),
            "[a-z]{0,6}"
        ).prop_map(|(a, w, b)| format!("{a}{w}{b}").into_bytes()),
        2 => proptest::sample::select(words).prop_map(String::into_bytes),
        2 => proptest::sample::select(roots.clone()).prop_map(String::into_bytes),
        2 => (
            "[a-z]{0,4}",
            proptest::sample::select(roots),
            "[a-z]{0,4}"
        ).prop_map(|(a, w, b)| format!("{a}{w}{b}").into_bytes()),
    ]
}

/// The forging order's inputs: seats and the round.
pub fn order_cases() -> impl Strategy<Value = (usize, u32)> {
    (
        prop_oneof![1usize..=60, Just(53usize), Just(1usize), Just(2usize)],
        prop_oneof![1u32..=200, any::<u32>()],
    )
}

/// Text offered to the amount reader: digits, near the limit of `u128`, and the shapes it refuses.
pub fn amount_texts() -> impl Strategy<Value = String> {
    const MAX: &str = "340282366920938463463374607431768211455";
    prop_oneof![
        4 => any::<u128>().prop_map(|v| v.to_string()),
        2 => (0u128..1_000_000).prop_map(|v| v.to_string()),
        2 => Just(MAX.to_string()),
        2 => Just("340282366920938463463374607431768211456".to_string()),
        2 => "[1-9][0-9]{0,59}",
        2 => "0[0-9]{1,5}",
        2 => "[+-][0-9]{1,6}",
        1 => "[0-9]{1,4}[eE][0-9]{1,2}",
        1 => "[0-9]{1,4}[.,][0-9]{1,3}",
        1 => "[0-9 ]{1,6}",
        1 => Just(String::new()),
    ]
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}
