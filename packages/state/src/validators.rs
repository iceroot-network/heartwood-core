//! Validator records (`docs/spec/state.md`, Validator).
//!
//! Group ID2-E. A validator has a name, a consensus key and a node key, each with the height it was
//! registered, an optional pending consensus key and the round that enacts it, a status, the height
//! of its latest `VALIDATOR_RESIGN`, optional reward-sharing terms, its registration height and
//! the production counters that the interface serves. The record never leaves the set: a
//! permanently resigned validator keeps its name and its record. Keys stay reserved in the key
//! index for ever; the active keys are read from here.

use std::collections::BTreeMap;

use heartwood_crypto::transactions::types::MAX_SHARE_BASIS_POINTS;
use heartwood_primitives::{Address, Amount, AnyPublicKey, KeyId, Name};

use crate::errors::StateError;
use crate::round_state::enactment_round;

/// A validator key with the height it was registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    /// The key.
    pub key: AnyPublicKey,
    /// The height of the block that registered it.
    pub since: u32,
}

impl KeyRecord {
    /// The key id.
    pub fn key_id(&self) -> KeyId {
        self.key.key_id()
    }
}

/// The two keys of a validator and a consensus key that is waiting for its round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorKeys {
    /// The consensus key in force for the current round.
    pub consensus: KeyRecord,
    /// The node key, in force at once.
    pub node: KeyRecord,
    /// A replacement consensus key (its `since` is the registration height) and the round whose
    /// start enacts it.
    pub pending_consensus: Option<(KeyRecord, u32)>,
}

/// A validator's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ValidatorStatus {
    /// 0: active.
    Active,
    /// 1: resigned temporarily.
    ResignedTemporarily,
    /// 2: resigned permanently.
    ResignedPermanently,
}

impl ValidatorStatus {
    /// The status byte of the digest.
    pub const fn code(self) -> u8 {
        match self {
            ValidatorStatus::Active => 0,
            ValidatorStatus::ResignedTemporarily => 1,
            ValidatorStatus::ResignedPermanently => 2,
        }
    }
}

/// Reward-sharing terms (`SHARE_DECLARE`): stored, never paid by consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareTerms {
    /// The share in basis points, 0 to 10,000.
    pub share_bp: u16,
    /// The payout interval in days: 1 or 7.
    pub interval_days: u8,
    /// Where the share is paid.
    pub payout: Address,
    /// The height of the block that set the terms.
    pub changed_at: u32,
}

impl ShareTerms {
    /// Whether the share is at most 10,000 basis points and the interval is 1 or 7 days.
    pub fn in_range(&self) -> bool {
        self.share_bp <= MAX_SHARE_BASIS_POINTS && matches!(self.interval_days, 1 | 7)
    }
}

/// The counters of the blocks a validator produced; no rule reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Production {
    /// Blocks produced.
    pub produced: u32,
    /// The sum of `total_fee` of those blocks.
    pub forged_fees: Amount,
    /// The burned part of those fees.
    pub burned_fees: Amount,
    /// The sum of `reward` of those blocks, donations included.
    pub forged_rewards: Amount,
    /// The donations taken from those rewards.
    pub donations: Amount,
    /// The id of the latest produced block.
    pub last_block: Option<[u8; 32]>,
}

/// A registered validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorRecord {
    /// The validator's account.
    pub account: Address,
    /// The validator's name (the account's name).
    pub name: Name,
    /// The keys.
    pub keys: ValidatorKeys,
    /// The status.
    pub status: ValidatorStatus,
    /// The height of the block that carried the latest `VALIDATOR_RESIGN` of any kind; 0 if none.
    pub resigned: u32,
    /// The reward-sharing terms, if declared.
    pub terms: Option<ShareTerms>,
    /// The registration height.
    pub registered: u32,
    /// The production counters.
    pub production: Production,
}

impl ValidatorRecord {
    /// The record a `VALIDATOR_REGISTER` at `height` creates: active, both keys registered at
    /// `height`, no pending key, no terms, no production, never resigned.
    pub fn registered_at(
        account: Address,
        name: Name,
        consensus: AnyPublicKey,
        node: AnyPublicKey,
        height: u32,
    ) -> ValidatorRecord {
        ValidatorRecord {
            account,
            name,
            keys: ValidatorKeys {
                consensus: KeyRecord {
                    key: consensus,
                    since: height,
                },
                node: KeyRecord {
                    key: node,
                    since: height,
                },
                pending_consensus: None,
            },
            status: ValidatorStatus::Active,
            resigned: 0,
            terms: None,
            registered: height,
            production: Production::default(),
        }
    }
}

/// The validators, keyed by account address and ascending by it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatorSet {
    records: BTreeMap<Address, ValidatorRecord>,
}

impl ValidatorSet {
    /// An empty set.
    pub fn new() -> ValidatorSet {
        ValidatorSet::default()
    }

    /// The validator of `account`.
    pub fn get(&self, account: &Address) -> Option<&ValidatorRecord> {
        self.records.get(account)
    }

    /// The number of validators, whatever their status.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether there is no validator.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The validators, ascending by account.
    pub fn iter(&self) -> impl Iterator<Item = &ValidatorRecord> {
        self.records.values()
    }

    /// The number of validators whose status is `status`.
    pub fn count_with_status(&self, status: ValidatorStatus) -> usize {
        self.records
            .values()
            .filter(|record| record.status == status)
            .count()
    }

    /// The consensus key in force for `account` (not the pending one).
    pub fn consensus_key(&self, account: &Address) -> Option<&AnyPublicKey> {
        self.records
            .get(account)
            .map(|record| &record.keys.consensus.key)
    }

    /// Insert or replace a record. Used by the ledger (journaled) and by the records' import.
    pub fn put(&mut self, record: ValidatorRecord) -> Option<ValidatorRecord> {
        self.records.insert(record.account, record)
    }

    /// Remove the record of `account`. Used by the ledger's undo: a registration that is taken back.
    pub fn remove(&mut self, account: &Address) -> Option<ValidatorRecord> {
        self.records.remove(account)
    }

    /// Enact the pending consensus keys whose round is `round` (step 3 of the round start): the
    /// pending key becomes the consensus key and the pending field empties. Returns the accounts
    /// that changed, ascending. A pending key whose round is earlier than `round` is an
    /// invariant error: no round start can have skipped it. The set is left as it was on error.
    pub fn enact_pending(&mut self, round: u32) -> Result<Vec<Address>, StateError> {
        let missed = self.records.values().any(|record| {
            record
                .keys
                .pending_consensus
                .as_ref()
                .is_some_and(|(_, at_round)| *at_round < round)
        });
        if missed {
            return Err(StateError::Invariant(
                "a pending consensus key was not enacted at its round",
            ));
        }
        let mut changed = Vec::new();
        for record in self.records.values_mut() {
            let due = record
                .keys
                .pending_consensus
                .as_ref()
                .is_some_and(|(_, at_round)| *at_round == round);
            if !due {
                continue;
            }
            if let Some((key, _)) = record.keys.pending_consensus.take() {
                record.keys.consensus = key;
                changed.push(record.account);
            }
        }
        Ok(changed)
    }

    /// Enact the pending consensus keys of `accounts` (the round start of a round by slot, whose
    /// due keys the caller has picked): each pending key becomes the consensus key and the pending
    /// field empties. An account with no record or no pending key is an invariant error, and the
    /// set is left as it was.
    pub fn enact_pending_of(&mut self, accounts: &[Address]) -> Result<(), StateError> {
        let missing = accounts.iter().any(|account| {
            self.records
                .get(account)
                .is_none_or(|record| record.keys.pending_consensus.is_none())
        });
        if missing {
            return Err(StateError::Invariant(
                "a key is enacted for a validator without a pending consensus key",
            ));
        }
        for account in accounts {
            if let Some(record) = self.records.get_mut(account)
                && let Some((key, _)) = record.keys.pending_consensus.take()
            {
                record.keys.consensus = key;
            }
        }
        Ok(())
    }

    /// Check the set's invariants: a pending key's round is the enactment round of its
    /// registration height (`round_state::enactment_round(since, active_validators)`), the key ids
    /// of one record differ (consensus, node and pending), and the terms are in range.
    pub fn check(&self, active_validators: u8) -> Result<(), StateError> {
        for (account, record) in &self.records {
            if &record.account != account {
                return Err(StateError::Invariant(
                    "a validator record is filed under another account",
                ));
            }
            let consensus = record.keys.consensus.key_id();
            let node = record.keys.node.key_id();
            if consensus == node {
                return Err(StateError::Invariant(
                    "a validator's consensus key and node key are the same key",
                ));
            }
            if let Some((pending, at_round)) = &record.keys.pending_consensus {
                let id = pending.key_id();
                if id == consensus || id == node {
                    return Err(StateError::Invariant(
                        "a validator's pending key is one of its current keys",
                    ));
                }
                if *at_round != enactment_round(pending.since, active_validators)? {
                    return Err(StateError::Invariant(
                        "a pending consensus key has the wrong enactment round",
                    ));
                }
            }
            if record.terms.as_ref().is_some_and(|terms| !terms.in_range()) {
                return Err(StateError::Invariant(
                    "a validator's terms are out of range",
                ));
            }
        }
        Ok(())
    }
}
