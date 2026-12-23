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
use crate::accounts::vote_weights::is_validator_account;
use crate::accounts::{VoteWeightRules, split_shares};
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
    /// The accounts that carried weight for the validator: a share of their balance above 0.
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
    // The voters of each name, in one pass: an account counts for a name its vote lists when it
    // holds ROOT, is not over the threshold, is not a validator account and its share toward the
    // name is above 0 (an account of a few base units can leave a name a share of 0).
    let mut voters: BTreeMap<&Name, u32> = BTreeMap::new();
    for (address, account) in ledger.accounts().iter() {
        let balance = account.balance(AssetId::ROOT);
        if over.contains(address)
            || is_validator_account(ledger.validators(), address)
            || balance.units() == 0
        {
            continue;
        }
        let Some(vote) = account.vote() else {
            continue;
        };
        for (entry, share) in vote.iter().zip(split_shares(balance, vote)?) {
            if share.units() == 0 {
                continue;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::VoteEntry;
    use crate::validators::{KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorStatus};
    use heartwood_crypto::Milestones;
    use heartwood_primitives::{Amount, AnyPublicKey, Hrp, SchemeId};

    fn params() -> Params {
        let file = "{\"milestones\":[{\"height\":1,\"activeValidators\":2,\"blockTime\":8,\
              \"reward.tiers\":[\"1\",\"2\",\"3\",\"4\",\"5\"],\"reward.secondary\":\"6\",\
              \"voteWeight.supplyThresholdBasisPoints\":500}]}";
        Milestones::load(file, Hrp::Tice).unwrap().at(1).clone()
    }

    fn key(byte: u8) -> KeyRecord {
        let mut bytes = vec![byte; 1952];
        bytes[40] = 1;
        KeyRecord {
            key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
            since: 1,
        }
    }

    fn validator(byte: u8, label: &str) -> ValidatorRecord {
        ValidatorRecord {
            account: Address::from_bytes([byte; 32]),
            name: Name::new(label).unwrap(),
            keys: ValidatorKeys {
                consensus: key(byte),
                node: key(byte.wrapping_add(100)),
                pending_consensus: None,
            },
            status: ValidatorStatus::Active,
            resigned: 0,
            activity: Default::default(),
            terms: None,
            registered: 1,
            production: Default::default(),
        }
    }

    fn vote(pairs: &[(&str, u16)]) -> Option<Vec<VoteEntry>> {
        let entries = pairs.iter().map(|(label, basis_points)| VoteEntry {
            validator: Name::new(label).unwrap(),
            basis_points: *basis_points,
        });
        Some(entries.collect())
    }

    /// An account carries weight for a validator only when its share toward it is above 0
    /// (`api.md` `ranking.voters`, `indexer.md` voter-weight). One base unit split 50/50 goes to
    /// the first name, so the second name has no voter.
    #[test]
    fn an_account_whose_share_toward_a_validator_is_zero_is_not_its_voter() {
        let mut ledger = Ledger::new();
        let supply = Amount::new(1_000_000);
        ledger
            .parts_mut()
            .supply
            .record_issued(AssetId::ROOT, supply)
            .unwrap();
        for (byte, label) in [(1, "valpha"), (2, "vbeta")] {
            ledger.insert_validator(validator(byte, label)).unwrap();
        }
        let small = Address::from_bytes([9; 32]);
        ledger.credit(small, AssetId::ROOT, Amount::new(1)).unwrap();
        let both = vote(&[("valpha", 5_000), ("vbeta", 5_000)]);
        ledger
            .modify_account(small, |account| {
                account.set_vote(both);
                Ok(())
            })
            .unwrap();
        // An account that holds ROOT and has no vote is nobody's voter.
        let silent = Address::from_bytes([8; 32]);
        ledger
            .credit(silent, AssetId::ROOT, Amount::new(7))
            .unwrap();
        let table = rank_table(&ledger, 1, &params()).unwrap();
        let row = |label: &str| {
            let name = Name::new(label).unwrap();
            let row = table.rows.iter().find(|row| row.name == name).unwrap();
            (row.weight, row.voters)
        };
        assert_eq!(row("valpha"), (1, 1));
        assert_eq!(row("vbeta"), (0, 0));
    }
}
