//! The ranking table of a round: a derived read for the node API, never part of the state digest.
//!
//! The table is taken from the ledger at the round's snapshot (the state after the block that ends
//! the previous round, `votes.md` section 4). It lists every validator that was active, in rank
//! order with its seat, weight and the number of accounts that carried weight for it, and the
//! accounts that exceeded the supply threshold at the snapshot. It reads the ledger and changes
//! nothing; the one pass over the accounts counts the voters of every validator at once.

use std::collections::BTreeMap;

use heartwood_crypto::Params;
use heartwood_primitives::{Address, AssetId, Name};

use super::ranking::rank_by_weight;
use super::snapshot::take_snapshot;
use crate::accounts::VoteWeightRules;
use crate::accounts::vote_weights::is_validator_account;
use crate::errors::StateError;
use crate::ledger::Ledger;

/// A validator's place in a [`RankTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankRow {
    /// The validator's name.
    pub name: Name,
    /// The rank among the active validators, from 1.
    pub rank: u32,
    /// Whether the rank was within the seats.
    pub seated: bool,
    /// The weight at the snapshot, in base units.
    pub weight: u128,
    /// The accounts that carried weight for the validator.
    pub voters: u32,
}

/// The ranking of one round's snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RankTable {
    /// The round of the snapshot.
    pub round: u32,
    /// The active validators in rank order (rank 1 first).
    pub rows: Vec<RankRow>,
    /// The accounts whose ROOT balance exceeded the supply threshold, ascending by address (at
    /// most 19).
    pub over_threshold: Vec<Address>,
}

/// The table of round `round` from `ledger` as it stands, under the milestone values `params`.
pub fn rank_table(ledger: &Ledger, round: u32, params: &Params) -> Result<RankTable, StateError> {
    let seats = usize::from(
        params
            .active_validators
            .ok_or(StateError::Invariant("activeValidators is unset"))?,
    );
    let rules = VoteWeightRules::from_params(params)?;
    let snapshot = take_snapshot(ledger, &rules)?;
    let ranked = rank_by_weight(ledger.validators(), &snapshot.weights);
    let over = ledger.vote_weights().voters_above(snapshot.threshold);
    // The voters of each name, in one pass: an account counts for the names its vote lists when
    // it holds ROOT, is not over the threshold and is not a validator account.
    let mut voters: BTreeMap<&Name, u32> = BTreeMap::new();
    for (address, account) in ledger.accounts().iter() {
        if over.contains(address)
            || is_validator_account(ledger.validators(), address)
            || account.balance(AssetId::ROOT).units() == 0
        {
            continue;
        }
        for entry in account.vote().unwrap_or_default() {
            let count = voters.entry(&entry.validator).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    let mut rows = Vec::with_capacity(ranked.len());
    for (index, ranked) in ranked.iter().enumerate() {
        let rank = u32::try_from(index.saturating_add(1))
            .map_err(|_| StateError::Invariant("a rank passes u32"))?;
        rows.push(RankRow {
            name: ranked.name.clone(),
            rank,
            seated: index < seats,
            weight: ranked.weight.units(),
            voters: voters.get(&ranked.name).copied().unwrap_or(0),
        });
    }
    Ok(RankTable {
        round,
        rows,
        over_threshold: over,
    })
}
