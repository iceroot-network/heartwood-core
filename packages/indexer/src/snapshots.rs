//! What a block that starts a round saves about the round's snapshot: the ranking rows
//! (`indexer.md` section 2.9) with the self-funded part of each weight (section 7), what each voter
//! gives each validator that has declared reward-sharing terms (section 6.4), and the status
//! changes of the block's validators.
//!
//! The voters' weights are saved as changes: from a snapshot block on, a voter's weight toward a
//! validator is the newest row at or below the block, and a weight of 0 ends it. A snapshot in
//! which nothing changed adds no row. Only a validator with a declaration at or below the snapshot
//! block has rows: an interval starts at least 24 hours after its terms were declared, so no
//! interval has a snapshot from before the declaration.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Transaction, params};

use crate::writer::{BlockRecord, IndexError, blob16, int, read16, read32};

/// Save the block's status changes.
pub(crate) fn insert_statuses(
    transaction: &Transaction<'_>,
    block: &BlockRecord,
) -> Result<(), IndexError> {
    for row in &block.statuses {
        transaction.execute(
            "INSERT INTO validator_status (height, position, validator, status)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                int(block.height),
                int(row.position),
                row.validator.as_slice(),
                i64::from(row.status)
            ],
        )?;
    }
    Ok(())
}

/// The voters the validator's account has sent a transfer output in a block up to `height`, the
/// height of the state the snapshot was taken on.
fn funded_among(
    transaction: &Transaction<'_>,
    validator: &[u8; 32],
    voters: &BTreeMap<[u8; 32], u128>,
    height: u32,
) -> Result<BTreeSet<[u8; 32]>, IndexError> {
    let mut statement = transaction.prepare_cached(
        "SELECT 1 FROM received
         WHERE sender = ?1 AND address = ?2 AND kind = 'transfer' AND height <= ?3 LIMIT 1",
    )?;
    let mut out = BTreeSet::new();
    for voter in voters.keys() {
        let funded = statement
            .query_row(
                params![validator.as_slice(), voter.as_slice(), int(height)],
                |_| Ok(()),
            )
            .optional()?;
        if funded.is_some() {
            out.insert(*voter);
        }
    }
    Ok(out)
}

/// The weights the newest rows below `height` give each voter of `validator`, without the voters
/// whose newest row ends their weight.
fn held(
    transaction: &Transaction<'_>,
    validator: &[u8; 32],
    height: u32,
) -> Result<BTreeMap<[u8; 32], u128>, IndexError> {
    let mut statement = transaction.prepare_cached(
        "SELECT voter, weight, MAX(height) FROM snapshot_voters
         WHERE validator = ?1 AND height < ?2 GROUP BY voter",
    )?;
    let rows = statement.query_map(params![validator.as_slice(), int(height)], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (voter, weight) = row?;
        let weight = read16(&weight)?;
        if weight > 0 {
            out.insert(read32(&voter)?, weight);
        }
    }
    Ok(out)
}

/// Save the ranking rows of the block and the voters' weights.
pub(crate) fn insert_rounds(
    transaction: &Transaction<'_>,
    block: &BlockRecord,
) -> Result<(), IndexError> {
    if block.rounds.is_empty() {
        return Ok(());
    }
    let mut by_validator: BTreeMap<[u8; 32], BTreeMap<[u8; 32], u128>> = BTreeMap::new();
    for row in &block.weights {
        by_validator
            .entry(row.validator)
            .or_default()
            .insert(row.voter, row.weight);
    }
    let mut funded: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
    let no_voters = BTreeMap::new();
    let rounds: BTreeSet<u32> = block.rounds.iter().map(|row| row.round).collect();
    for round in rounds {
        transaction.execute(
            "INSERT INTO snapshot_rounds (height, round) VALUES (?1, ?2)",
            params![int(block.height), int(round)],
        )?;
    }
    for row in &block.rounds {
        if let std::collections::btree_map::Entry::Vacant(slot) = funded.entry(row.validator) {
            let voters = by_validator.get(&row.validator).unwrap_or(&no_voters);
            slot.insert(funded_among(
                transaction,
                &row.validator,
                voters,
                row.snapshot_height,
            )?);
        }
        let (mut own, mut own_count) = (0_u128, 0_u32);
        if let (Some(voters), Some(addresses)) =
            (by_validator.get(&row.validator), funded.get(&row.validator))
        {
            for (voter, weight) in voters {
                if addresses.contains(voter) {
                    own = own.saturating_add(*weight);
                    own_count = own_count.saturating_add(1);
                }
            }
        }
        transaction.execute(
            "INSERT INTO round_snapshots (height, round, validator, rank, seated, vote_weight,
                voters, self_funded, funded_voters, consensus_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                int(block.height),
                int(row.round),
                row.validator.as_slice(),
                int(row.rank),
                i64::from(row.seated),
                blob16(row.vote_weight).as_slice(),
                int(row.voters),
                blob16(own).as_slice(),
                int(own_count),
                row.consensus_key.as_ref().map(<[u8; 32]>::as_slice),
            ],
        )?;
    }
    let declared: Vec<[u8; 32]> = {
        let mut statement = transaction
            .prepare_cached("SELECT DISTINCT validator FROM share_terms WHERE height <= ?1")?;
        let rows = statement.query_map([int(block.height)], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(read32(&row?)?);
        }
        out
    };
    let none = BTreeMap::new();
    for validator in declared {
        let now = by_validator.get(&validator).unwrap_or(&none);
        let before = held(transaction, &validator, block.height)?;
        let mut changes: Vec<([u8; 32], u128)> = Vec::new();
        for (voter, weight) in now {
            if before.get(voter) != Some(weight) {
                changes.push((*voter, *weight));
            }
        }
        for voter in before.keys() {
            if !now.contains_key(voter) {
                changes.push((*voter, 0));
            }
        }
        for (voter, weight) in changes {
            transaction.execute(
                "INSERT INTO snapshot_voters (height, validator, voter, weight)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    int(block.height),
                    validator.as_slice(),
                    voter.as_slice(),
                    blob16(weight).as_slice()
                ],
            )?;
        }
    }
    Ok(())
}
