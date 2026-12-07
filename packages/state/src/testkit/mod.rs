//! Test support for the state crate (compiled for tests only): a small deterministic generator,
//! the specification's example keys, and a builder of random states that keep every invariant of
//! the state, so that a property over states can start from a state that is right.
//!
//! No signature is made or checked here, and no crafted input: a state is built from records.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, Name, SchemeId};

use crate::accounts::{Account, AuthRecord, VoteEntry};
use crate::key_index::{Membership, MembershipRole};
use crate::ledger::Ledger;
use crate::machine::{State, Tip};
use crate::names::NameRecord;
use crate::round_state::{MissedSlot, RoundState, enactment_round};
use crate::supply::{RootCounters, SupplyCounters, SupplyLedger};
use crate::validators::{
    KeyRecord, Production, ShareTerms, ValidatorKeys, ValidatorRecord, ValidatorStatus,
};

#[cfg(test)]
mod ac_model_states;
#[cfg(test)]
mod asset_layer;
#[cfg(test)]
mod asset_properties;
#[cfg(test)]
mod check_tests;
#[cfg(test)]
mod model_states;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod supply_touched;
#[cfg(test)]
mod supply_undo;

/// A xorshift64* generator, so the properties need no extra dependency and every failure can be
/// reproduced from its seed.
#[derive(Debug, Clone)]
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A number below `bound` (0 when `bound` is 0).
    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 { 0 } else { self.next() % bound }
    }

    pub(crate) fn index(&mut self, bound: usize) -> usize {
        usize::try_from(self.below(u64::try_from(bound).unwrap_or(u64::MAX))).unwrap_or(0)
    }

    pub(crate) fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub(crate) fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word);
        }
        out
    }

    pub(crate) fn address(&mut self) -> Address {
        Address::from_bytes(self.bytes32())
    }

    /// An amount: often small, sometimes large, sometimes enormous (below 2^100, so a few of them
    /// still sum within 128 bits).
    pub(crate) fn amount(&mut self) -> Amount {
        Amount::new(match self.below(4) {
            0 => u128::from(self.below(1000)),
            1 => u128::from(self.next()),
            2 => (u128::from(self.next()) << 36) | u128::from(self.below(1 << 36)),
            _ => u128::from(self.next()) * 1_000_000_007,
        })
    }

    pub(crate) fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.index(i + 1);
            items.swap(i, j);
        }
    }

    /// A name of 3 to 12 letters.
    pub(crate) fn name(&mut self) -> Name {
        let length = 3 + self.index(10);
        let text: String = (0..length)
            .map(|_| char::from(b'a' + u8::try_from(self.below(26)).unwrap_or(0)))
            .collect();
        Name::new(&text).expect("letters")
    }
}

/// A vote for the validators `names` (ascending, at least one): every entry above 0 and the
/// entries sum to 10,000, as a vote does.
pub(crate) fn random_vote(rng: &mut Rng, names: &BTreeSet<Name>) -> Vec<VoteEntry> {
    assert!(!names.is_empty(), "a vote names at least one validator");
    let mut remaining = 10_000u32;
    let mut left = u32::try_from(names.len()).expect("a few names");
    let mut entries = Vec::new();
    for validator in names {
        left -= 1;
        let take = if left == 0 {
            remaining
        } else {
            1 + u32::try_from(rng.below(u64::from(remaining - left))).expect("a share")
        };
        remaining -= take;
        entries.push(VoteEntry {
            validator: validator.clone(),
            basis_points: u16::try_from(take).expect("a share"),
        });
    }
    entries
}

/// The example key of the specification (`primitives.md`, Example keys) for a label.
pub(crate) fn example_key(label: &str) -> AnyPublicKey {
    let seed = format!("spec-example/key/{label}");
    let mut key = Vec::new();
    let mut counter = 0u32;
    while key.len() < 1952 {
        let mut input = seed.clone().into_bytes();
        input.extend_from_slice(&counter.to_le_bytes());
        key.extend_from_slice(&sha256(&input));
        counter += 1;
    }
    key.truncate(1952);
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &key).expect("an example key")
}

pub(crate) fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

pub(crate) fn name(text: &str) -> Name {
    Name::new(text).expect("a name")
}

pub(crate) fn tip(height: u32, byte: u8, timestamp: u32) -> Tip {
    Tip {
        height,
        id: BlockId::from_bytes([byte; 32]),
        timestamp,
    }
}

/// A state with `size` accounts (and up to 8 validators among them) that satisfies every invariant
/// the state checks: the indexes agree with the records, every current key has its membership (and
/// some retired keys keep theirs), names have one holder, a validator's name is its account's, the
/// counters balance against the balances, the forging order is a permutation of the seats.
pub(crate) fn random_state(rng: &mut Rng, size: usize) -> State {
    random_parts(rng, size).into_state()
}

/// The parts of a state, for a test that changes the ledger before it makes the state.
#[derive(Debug, Clone)]
pub(crate) struct Parts {
    pub(crate) ledger: Ledger,
    pub(crate) round: RoundState,
    pub(crate) missed: Vec<MissedSlot>,
    pub(crate) tip: Tip,
}

impl Parts {
    pub(crate) fn into_state(self) -> State {
        State::from_parts(self.ledger, self.round, self.missed, self.tip, None)
    }

    pub(crate) fn state(&self) -> State {
        self.clone().into_state()
    }
}

/// [`random_state`], in parts.
pub(crate) fn random_parts(rng: &mut Rng, size: usize) -> Parts {
    let mut keys = 0u64;
    let mut fresh_key = |rng: &mut Rng| {
        keys += 1;
        example_key(&format!("k{}-{}", rng.next(), keys))
    };
    let extra_asset = AssetId::from_bytes(rng.bytes32());
    let mut ledger = Ledger::new();
    let mut taken: BTreeSet<Name> = BTreeSet::new();
    let fresh_name = |rng: &mut Rng, taken: &mut BTreeSet<Name>| loop {
        let candidate = rng.name();
        if taken.insert(candidate.clone()) {
            return candidate;
        }
    };

    let mut addresses: Vec<Address> = Vec::new();
    while addresses.len() < size {
        let candidate = rng.address();
        if !addresses.contains(&candidate) {
            addresses.push(candidate);
        }
    }
    addresses.sort();
    let validator_count = rng.index(size.min(8) + 1);
    let mut validator_slots: Vec<usize> = (0..addresses.len()).collect();
    rng.shuffle(&mut validator_slots);
    validator_slots.truncate(validator_count);
    let validator_set: BTreeSet<usize> = validator_slots.into_iter().collect();

    let mut accounts: BTreeMap<Address, Account> = BTreeMap::new();
    let mut memberships: Vec<(KeyId, Membership)> = Vec::new();
    let mut records: Vec<ValidatorRecord> = Vec::new();
    let mut names: BTreeMap<Name, NameRecord> = BTreeMap::new();
    let mut multisig_pool: Vec<AnyPublicKey> = Vec::new();
    let mut hosted = [Amount::ZERO; 2];

    for (slot, address) in addresses.iter().enumerate() {
        let mut account = Account::empty(*address);
        let is_validator = validator_set.contains(&slot);
        account.set_nonce(if rng.chance(50) {
            rng.below(40)
        } else {
            rng.next()
        });
        for (which, asset) in [AssetId::ROOT, extra_asset].into_iter().enumerate() {
            if rng.chance(if which == 0 { 70 } else { 15 }) {
                let amount = rng.amount();
                if hosted[which].checked_add(amount).is_ok() {
                    hosted[which] = hosted[which].checked_add(amount).expect("checked");
                    account.credit(asset, amount).expect("a balance");
                }
            }
        }
        match rng.below(if is_validator { 2 } else { 5 }) {
            0 | 1 => {
                let key = fresh_key(rng);
                memberships.push((
                    key.key_id(),
                    Membership {
                        role: MembershipRole::Account,
                        holder: *address,
                    },
                ));
                account.set_auth(AuthRecord::Key(key));
            }
            2 => {
                let first = fresh_key(rng);
                let second = fresh_key(rng);
                memberships.push((
                    first.key_id(),
                    Membership {
                        role: MembershipRole::Account,
                        holder: *address,
                    },
                ));
                memberships.push((
                    second.key_id(),
                    Membership {
                        role: MembershipRole::Second,
                        holder: *address,
                    },
                ));
                account.set_auth(AuthRecord::KeyAndSecond {
                    account: first,
                    second,
                });
            }
            3 => {
                let members_count = 2 + rng.index(4);
                let mut members: Vec<AnyPublicKey> = Vec::new();
                while members.len() < members_count {
                    let key = if !multisig_pool.is_empty() && rng.chance(40) {
                        multisig_pool[rng.index(multisig_pool.len())].clone()
                    } else {
                        let key = fresh_key(rng);
                        multisig_pool.push(key.clone());
                        key
                    };
                    if !members.contains(&key) {
                        members.push(key);
                    }
                }
                for member in &members {
                    memberships.push((
                        member.key_id(),
                        Membership {
                            role: MembershipRole::Member,
                            holder: *address,
                        },
                    ));
                }
                let threshold = 1 + u8::try_from(rng.index(members.len())).unwrap_or(0);
                account.set_auth(AuthRecord::Multisig { threshold, members });
            }
            _ => {}
        }
        if is_validator || rng.chance(25) {
            let own = fresh_name(rng, &mut taken);
            names.insert(
                own.clone(),
                NameRecord {
                    holder: *address,
                    registered_at: 1 + u32::try_from(rng.below(1000)).unwrap_or(0),
                    transfer_count: u32::try_from(rng.below(4)).unwrap_or(0),
                    last_claim_at: u32::try_from(rng.below(1000)).unwrap_or(0),
                },
            );
            account.set_name(Some(own));
        }
        if is_validator {
            account.mark_validator();
            let own_name = account.name().cloned().expect("a validator has a name");
            let consensus = fresh_key(rng);
            let node = fresh_key(rng);
            memberships.push((
                consensus.key_id(),
                Membership {
                    role: MembershipRole::Consensus,
                    holder: *address,
                },
            ));
            memberships.push((
                node.key_id(),
                Membership {
                    role: MembershipRole::Node,
                    holder: *address,
                },
            ));
            let pending_consensus = if rng.chance(30) {
                let pending = fresh_key(rng);
                memberships.push((
                    pending.key_id(),
                    Membership {
                        role: MembershipRole::Consensus,
                        holder: *address,
                    },
                ));
                Some((
                    KeyRecord {
                        key: pending,
                        since: 1 + u32::try_from(rng.below(500)).unwrap_or(0),
                    },
                    2 + u32::try_from(rng.below(30)).unwrap_or(0),
                ))
            } else {
                None
            };
            if rng.chance(30) {
                // A replaced key keeps its membership for ever.
                let old = fresh_key(rng);
                let role = if rng.chance(50) {
                    MembershipRole::Consensus
                } else {
                    MembershipRole::Node
                };
                memberships.push((
                    old.key_id(),
                    Membership {
                        role,
                        holder: *address,
                    },
                ));
            }
            records.push(ValidatorRecord {
                account: *address,
                name: own_name,
                keys: ValidatorKeys {
                    consensus: KeyRecord {
                        key: consensus,
                        since: 1,
                    },
                    node: KeyRecord {
                        key: node,
                        since: 1 + u32::try_from(rng.below(5)).unwrap_or(0),
                    },
                    pending_consensus,
                },
                status: match rng.below(6) {
                    0 => ValidatorStatus::ResignedTemporarily,
                    1 => ValidatorStatus::ResignedPermanently,
                    _ => ValidatorStatus::Active,
                },
                resigned: u32::try_from(rng.below(300)).unwrap_or(0),
                terms: rng.chance(40).then(|| ShareTerms {
                    share_bp: u16::try_from(rng.below(10_001)).unwrap_or(0),
                    interval_days: if rng.chance(50) { 1 } else { 7 },
                    payout: rng.address(),
                    changed_at: u32::try_from(rng.below(400)).unwrap_or(0),
                }),
                registered: 1,
                production: Production {
                    produced: u32::try_from(rng.below(90)).unwrap_or(0),
                    forged_fees: rng.amount(),
                    burned_fees: rng.amount(),
                    forged_rewards: rng.amount(),
                    donations: rng.amount(),
                    last_block: rng.chance(70).then(|| rng.bytes32()),
                },
            });
        }
        if rng.chance(15) {
            // A key the account proved possession of and no longer uses.
            let key = fresh_key(rng);
            memberships.push((
                key.key_id(),
                Membership {
                    role: MembershipRole::Proven,
                    holder: *address,
                },
            ));
        }
        if !account.exists() {
            account.set_nonce(1);
        }
        accounts.insert(*address, account);
    }

    // Votes: accounts that are not validators vote for validator names, ascending.
    let validator_names: Vec<Name> = records.iter().map(|record| record.name.clone()).collect();
    if !validator_names.is_empty() {
        for account in accounts.values_mut() {
            if account.ever_validator() || !rng.chance(35) {
                continue;
            }
            let mut chosen: BTreeSet<Name> = BTreeSet::new();
            for _ in 0..(1 + rng.index(3)) {
                chosen.insert(validator_names[rng.index(validator_names.len())].clone());
            }
            account.set_vote(Some(random_vote(rng, &chosen)));
        }
    }

    // Supply: the counters balance against the balances.
    let mut counters = BTreeMap::new();
    for (which, asset) in [AssetId::ROOT, extra_asset].into_iter().enumerate() {
        let burned = Amount::new(u128::from(rng.next()));
        let issued = match hosted[which].checked_add(burned) {
            Ok(issued) => issued,
            Err(_) => hosted[which],
        };
        let burned = issued
            .checked_sub(hosted[which])
            .expect("issued covers hosted");
        // The informational subtotals are parts of the counters they belong to: rewards of
        // `issued`, burned fees of `burned`, donations of the rewards (`SupplyLedger::check_subtotals`).
        let root = asset.is_root().then(|| {
            let block_rewards = Amount::new(u128::from(rng.next())).min(issued);
            let burned_fees = Amount::new(u128::from(rng.below(1 << 40))).min(burned);
            let donations = Amount::new(u128::from(rng.below(1 << 40))).min(block_rewards);
            RootCounters {
                block_rewards,
                burned_fees,
                donations,
            }
        });
        counters.insert(
            asset,
            SupplyCounters {
                issued,
                burned,
                migrated_out: Amount::ZERO,
                hosted: hosted[which],
                root,
            },
        );
    }

    // A pending consensus key is enacted at the round its registration height gives, for the
    // number of seats the state has (`ValidatorSet::check`).
    if let Ok(seats) = u8::try_from(records.len()) {
        for record in &mut records {
            if let Some((pending, at_round)) = &mut record.keys.pending_consensus
                && let Ok(round) = enactment_round(pending.since, seats)
            {
                *at_round = round;
            }
        }
    }

    let seated: Vec<Address> = {
        let mut seats: Vec<Address> = records.iter().map(|record| record.account).collect();
        rng.shuffle(&mut seats);
        seats
    };
    let mut order = seated.clone();
    rng.shuffle(&mut order);
    let mut produced: BTreeMap<Address, u32> = BTreeMap::new();
    for account in &seated {
        if rng.chance(50) {
            produced.insert(*account, 1 + u32::try_from(rng.below(5)).unwrap_or(0));
        }
    }
    let round = RoundState::from_parts(
        1 + u32::try_from(rng.below(500)).unwrap_or(0),
        seated.clone(),
        order,
        produced,
    );
    let mut missed = Vec::new();
    let mut start = u32::try_from(rng.below(1_000_000)).unwrap_or(0);
    if !seated.is_empty() {
        for _ in 0..rng.index(5) {
            start += 1 + u32::try_from(rng.below(30)).unwrap_or(0);
            missed.push(MissedSlot {
                start_time: start,
                account: seated[rng.index(seated.len())],
            });
        }
    }

    {
        let parts = ledger.parts_mut();
        *parts.supply = SupplyLedger::from_counters(counters).expect("counters");
        for account in accounts.into_values() {
            parts
                .vote_weights
                .account_changed(None, Some(&account))
                .expect("vote weights");
            parts.accounts.put(account).expect("an account");
        }
        for record in records {
            parts.validators.put(record);
        }
        for (key, membership) in memberships {
            parts.key_index.add(key, membership);
        }
        for (name, record) in names {
            parts.names.set(name, Some(record));
        }
    }
    let tip = Tip {
        height: 2 + u32::try_from(rng.below(10_000)).unwrap_or(0),
        id: BlockId::from_bytes(rng.bytes32()),
        timestamp: u32::try_from(rng.below(1 << 30)).unwrap_or(0),
    };
    Parts {
        ledger,
        round,
        missed,
        tip,
    }
}
