//! The writes, as functions of the connection a chunk's transaction runs on. Every function
//! checks what the rows promise each other (the chain is contiguous, a balance belongs to a
//! changed account, a state record describes a stored block) and answers
//! [`DatabaseError::InvalidRow`] when they contradict; nothing here judges a consensus rule.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension};

use crate::errors::DatabaseError;
use crate::read;
use crate::records::{
    AssetExitRow, AssetIndexRow, ChainMeta, EscrowClose, EscrowIndexRow, FinalityChangeRow,
    MilestoneEntryRow, MissedRow, RecordWrite, RecoveryRow, RoundKeyRow, RoundRow, StateWrite,
    StoredBlock, UndoRow, ValidatorVersionRow,
};
use crate::values::{amount_blob, hex32, invalid};

/// The height and id of the last stored block.
fn tip(connection: &Connection) -> Result<Option<(i64, Vec<u8>)>, DatabaseError> {
    Ok(connection
        .prepare_cached("SELECT height, id FROM blocks ORDER BY height DESC LIMIT 1")?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?)
}

pub(crate) fn put_block(
    connection: &Connection,
    stored: &StoredBlock,
) -> Result<(), DatabaseError> {
    const T: &str = "blocks";
    let block = &stored.block;
    if u32::try_from(stored.transactions.len()).ok() != Some(block.number_of_transactions) {
        return Err(invalid(
            T,
            format!(
                "block {} counts {} transactions and carries {}",
                block.height,
                block.number_of_transactions,
                stored.transactions.len()
            ),
        ));
    }
    for (position, row) in (0u32..).zip(&stored.transactions) {
        if row.block_height != block.height || row.sequence != position {
            return Err(invalid(
                "transactions",
                format!(
                    "a row of block {} says block {} position {} and stands at position {position}",
                    block.height, row.block_height, row.sequence
                ),
            ));
        }
    }
    match tip(connection)? {
        None if block.height != 1 => {
            return Err(invalid(
                T,
                format!(
                    "the first block stored is at height {}, not 1",
                    block.height
                ),
            ));
        }
        Some((height, id)) => {
            if i64::from(block.height) != height.saturating_add(1) {
                return Err(invalid(
                    T,
                    format!(
                        "block {} does not follow the stored tip {height}",
                        block.height
                    ),
                ));
            }
            if block.previous_block.as_slice() != id.as_slice() {
                return Err(invalid(
                    T,
                    format!(
                        "block {} does not name the stored tip as its parent",
                        block.height
                    ),
                ));
            }
        }
        None => {}
    }
    connection
        .prepare_cached(
            "INSERT INTO blocks (height, id, version, timestamp, previous_block, \
             number_of_transactions, total_fee, reward, payload_length, payload_root, \
             witness_root, economics_hash, producer, max_height_previously_forged, \
             max_height_prevoted, validator_set_hash, witness) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )?
        .execute(rusqlite::params![
            i64::from(block.height),
            block.id.as_slice(),
            i64::from(block.version),
            i64::from(block.timestamp),
            block.previous_block.as_slice(),
            i64::from(block.number_of_transactions),
            amount_blob(block.total_fee).as_slice(),
            amount_blob(block.reward).as_slice(),
            i64::from(block.payload_length),
            block.payload_root.as_slice(),
            block.witness_root.as_slice(),
            block.economics_hash.as_slice(),
            block.producer.as_slice(),
            i64::from(block.max_height_previously_forged),
            i64::from(block.max_height_prevoted),
            block.validator_set_hash.as_slice(),
            block.witness.as_slice(),
        ])?;
    let mut insert = connection.prepare_cached(
        "INSERT INTO transactions (id, block_height, sequence, sender, type_group, type_id, \
         fee, bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for row in &stored.transactions {
        insert.execute(rusqlite::params![
            row.id.as_slice(),
            i64::from(row.block_height),
            i64::from(row.sequence),
            row.sender.as_slice(),
            i64::from(row.type_group),
            i64::from(row.type_id),
            amount_blob(row.fee).as_slice(),
            row.bytes.as_slice(),
        ])?;
    }
    Ok(())
}

/// Store or delete the records of one table whose key is a 32-byte column.
fn write_records(
    connection: &Connection,
    table: &'static str,
    key_column: &'static str,
    writes: &[RecordWrite<[u8; 32]>],
) -> Result<(), DatabaseError> {
    let mut seen = BTreeSet::new();
    let mut put = connection.prepare_cached(&format!(
        "INSERT OR REPLACE INTO {table} ({key_column}, record) VALUES (?1, ?2)"
    ))?;
    let mut delete =
        connection.prepare_cached(&format!("DELETE FROM {table} WHERE {key_column} = ?1"))?;
    for write in writes {
        if !seen.insert(write.key) {
            return Err(invalid(table, "a key is written twice in one block"));
        }
        match &write.record {
            Some(record) => {
                put.execute(rusqlite::params![write.key.as_slice(), record.as_slice()])?
            }
            None => delete.execute([write.key.as_slice()])?,
        };
    }
    Ok(())
}

pub(crate) fn put_state(connection: &Connection, write: &StateWrite) -> Result<(), DatabaseError> {
    // Accounts, and with them the balance rows of every changed account.
    write_records(connection, "accounts", "address", &write.accounts)?;
    let live: BTreeSet<[u8; 32]> = write
        .accounts
        .iter()
        .filter(|account| account.record.is_some())
        .map(|account| account.key)
        .collect();
    let mut delete_balances =
        connection.prepare_cached("DELETE FROM balances WHERE address = ?1")?;
    for account in &write.accounts {
        delete_balances.execute([account.key.as_slice()])?;
    }
    let mut insert_balance = connection
        .prepare_cached("INSERT INTO balances (address, asset_id, amount) VALUES (?1, ?2, ?3)")?;
    let mut seen = BTreeSet::new();
    for balance in &write.balances {
        if !live.contains(&balance.address) {
            return Err(invalid(
                "balances",
                "a balance row belongs to an account that is not written in the same block",
            ));
        }
        if balance.amount == 0 {
            return Err(invalid("balances", "a zero balance has no row"));
        }
        if !seen.insert((balance.address, balance.asset_id)) {
            return Err(invalid(
                "balances",
                "an account's asset has two balance rows",
            ));
        }
        insert_balance.execute(rusqlite::params![
            balance.address.as_slice(),
            balance.asset_id.as_slice(),
            amount_blob(balance.amount).as_slice(),
        ])?;
    }
    write_records(connection, "validators", "account", &write.validators)?;
    write_records(connection, "key_index", "key_id", &write.key_index)?;
    write_names(connection, write)?;
    write_records(connection, "asset_records", "asset_id", &write.assets)?;
    match &write.asset_layer {
        Some(Some(marker)) => {
            connection
                .prepare_cached("INSERT OR REPLACE INTO asset_layer (id, record) VALUES (1, ?1)")?
                .execute([marker.as_slice()])?;
        }
        Some(None) => {
            connection.execute("DELETE FROM asset_layer", [])?;
        }
        None => {}
    }
    write_records(connection, "escrow_entries", "escrow_id", &write.escrow)?;
    if let Some(supply) = &write.supply {
        connection
            .prepare_cached("INSERT OR REPLACE INTO supply (id, record) VALUES (1, ?1)")?
            .execute([supply.as_slice()])?;
    }
    if let Some((round, record)) = &write.round {
        connection
            .prepare_cached(
                "INSERT OR REPLACE INTO round_state (id, round, record) VALUES (1, ?1, ?2)",
            )?
            .execute(rusqlite::params![i64::from(*round), record.as_slice()])?;
        // The seated lists, key tables and set changes of rounds that have not begun are not
        // kept: after a revert or a rollback the round record names an earlier round.
        connection
            .prepare_cached("DELETE FROM rounds WHERE round > ?1")?
            .execute([i64::from(*round)])?;
        connection
            .prepare_cached("DELETE FROM round_keys WHERE round > ?1")?
            .execute([i64::from(*round)])?;
        connection
            .prepare_cached("DELETE FROM finality_changes WHERE effect_round > ?1")?
            .execute([i64::from(*round)])?;
    }
    if let Some(chain) = &write.chain {
        let stored = read::block_id_at(connection, chain.height)?;
        if stored != Some(chain.block_id) {
            return Err(invalid(
                "chain_state",
                format!(
                    "the chain record names a tip at height {} that is not a stored block",
                    chain.height
                ),
            ));
        }
        connection
            .prepare_cached(
                "INSERT OR REPLACE INTO chain_state (id, height, block_id, record) VALUES (1, ?1, ?2, ?3)",
            )?
            .execute(rusqlite::params![
                i64::from(chain.height),
                chain.block_id.as_slice(),
                chain.record.as_slice(),
            ])?;
    }
    Ok(())
}

fn write_names(connection: &Connection, write: &StateWrite) -> Result<(), DatabaseError> {
    const T: &str = "names";
    if write.names.len() != write.name_holders.len() {
        return Err(invalid(
            T,
            "the name writes and their holders differ in number",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut put = connection.prepare_cached(
        "INSERT OR REPLACE INTO names (name, holder, record) VALUES (?1, ?2, ?3)",
    )?;
    let mut delete = connection.prepare_cached("DELETE FROM names WHERE name = ?1")?;
    for (name, holder) in write.names.iter().zip(&write.name_holders) {
        if name.key.is_empty() {
            return Err(invalid(T, "a name is empty"));
        }
        if !seen.insert(name.key.clone()) {
            return Err(invalid(T, "a name is written twice in one block"));
        }
        match &name.record {
            Some(record) => put.execute(rusqlite::params![
                name.key.as_slice(),
                holder.as_slice(),
                record.as_slice()
            ])?,
            None => delete.execute([name.key.as_slice()])?,
        };
    }
    Ok(())
}

pub(crate) fn put_undo(connection: &Connection, row: &UndoRow) -> Result<(), DatabaseError> {
    if read::block_id_at(connection, row.height)?.is_none() {
        return Err(invalid(
            "undo",
            format!("there is no stored block at height {}", row.height),
        ));
    }
    connection
        .prepare_cached("INSERT OR REPLACE INTO undo (height, record) VALUES (?1, ?2)")?
        .execute(rusqlite::params![
            i64::from(row.height),
            row.record.as_slice()
        ])?;
    Ok(())
}

pub(crate) fn delete_undo_below(
    connection: &Connection,
    height: u32,
) -> Result<usize, DatabaseError> {
    Ok(connection
        .prepare_cached("DELETE FROM undo WHERE height < ?1")?
        .execute([i64::from(height)])?)
}

pub(crate) fn delete_blocks_above(
    connection: &Connection,
    height: u32,
) -> Result<(), DatabaseError> {
    if height == 0 {
        return Err(invalid(
            "blocks",
            "the genesis block is not deleted; reset the store instead",
        ));
    }
    let bound = i64::from(height);
    // The escrow entries a deleted block closed are open again; the ones it opened go with it
    // (below, by the cascade).
    connection
        .prepare_cached(
            "UPDATE escrow_index SET state = 0, closed_height = NULL, closed_transaction = NULL, \
             secret = NULL WHERE closed_height > ?1",
        )?
        .execute([bound])?;
    // Transactions, undo records and derived rows go with their block (ON DELETE CASCADE).
    connection
        .prepare_cached("DELETE FROM blocks WHERE height > ?1")?
        .execute([bound])?;
    connection
        .prepare_cached("DELETE FROM missed_blocks WHERE height > ?1")?
        .execute([bound])?;
    connection
        .prepare_cached("DELETE FROM milestone_entries WHERE height > ?1")?
        .execute([bound])?;
    Ok(())
}

pub(crate) fn put_round(connection: &Connection, row: &RoundRow) -> Result<(), DatabaseError> {
    const T: &str = "rounds";
    if row.validators.is_empty() {
        return Err(invalid(T, "a round seats no validator"));
    }
    let distinct: BTreeSet<&[u8; 32]> = row.validators.iter().collect();
    if distinct.len() != row.validators.len() {
        return Err(invalid(T, "a validator is seated twice in a round"));
    }
    connection
        .prepare_cached("DELETE FROM rounds WHERE round = ?1")?
        .execute([i64::from(row.round)])?;
    let mut insert = connection
        .prepare_cached("INSERT INTO rounds (round, position, validator) VALUES (?1, ?2, ?3)")?;
    for (position, validator) in (0i64..).zip(&row.validators) {
        insert.execute(rusqlite::params![
            i64::from(row.round),
            position,
            validator.as_slice()
        ])?;
    }
    Ok(())
}

/// Store the key table of one round: the rows are of one round, number its positions 0 to n - 1
/// once each, and hold distinct key ids (a key belongs to one account for ever, so no two seats
/// share one). The round's earlier table is replaced.
pub(crate) fn put_round_keys(
    connection: &Connection,
    rows: &[RoundKeyRow],
) -> Result<(), DatabaseError> {
    const T: &str = "round_keys";
    let Some(first) = rows.first() else {
        return Err(invalid(T, "a key table has no seat"));
    };
    let round = first.round;
    if rows.iter().any(|row| row.round != round) {
        return Err(invalid(T, "the rows of a key table are of one round"));
    }
    let mut positions: Vec<u32> = rows.iter().map(|row| row.position).collect();
    positions.sort_unstable();
    if !(0u32..)
        .zip(&positions)
        .all(|(number, position)| number == *position)
    {
        return Err(invalid(
            T,
            "the positions of a key table are 0 to n - 1, each once",
        ));
    }
    let distinct: BTreeSet<&[u8; 32]> = rows.iter().map(|row| &row.key_id).collect();
    if distinct.len() != rows.len() {
        return Err(invalid(T, "a key is seated twice in a round"));
    }
    connection
        .prepare_cached("DELETE FROM round_keys WHERE round = ?1")?
        .execute([i64::from(round)])?;
    let mut insert = connection
        .prepare_cached("INSERT INTO round_keys (round, position, key_id) VALUES (?1, ?2, ?3)")?;
    for row in rows {
        insert.execute(rusqlite::params![
            i64::from(row.round),
            i64::from(row.position),
            row.key_id.as_slice()
        ])?;
    }
    Ok(())
}

pub(crate) fn put_missed(connection: &Connection, rows: &[MissedRow]) -> Result<(), DatabaseError> {
    let tip_height = tip(connection)?.map(|(height, _)| height);
    let mut insert = connection.prepare_cached(
        "INSERT OR REPLACE INTO missed_blocks (timestamp, height, validator) VALUES (?1, ?2, ?3)",
    )?;
    for row in rows {
        if tip_height.is_none_or(|tip| i64::from(row.height) > tip) {
            return Err(invalid(
                "missed_blocks",
                "a missed slot is recorded above the stored tip",
            ));
        }
        insert.execute(rusqlite::params![
            i64::from(row.timestamp),
            i64::from(row.height),
            row.validator.as_slice()
        ])?;
    }
    Ok(())
}

/// Store the asset index rows of a block (derived rows: who created an asset, and where). The
/// block is stored; an asset has one row.
pub(crate) fn put_asset_index(
    connection: &Connection,
    rows: &[AssetIndexRow],
) -> Result<(), DatabaseError> {
    let mut insert = connection.prepare_cached(
        "INSERT INTO asset_index (asset_id, transaction_id, height, creator, symbol) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for row in rows {
        insert
            .execute(rusqlite::params![
                row.asset_id.as_slice(),
                row.transaction_id.as_slice(),
                i64::from(row.height),
                row.creator.as_slice(),
                row.symbol.as_slice(),
            ])
            .map_err(|error| constraint("asset_index", "an asset is indexed once", error))?;
    }
    Ok(())
}

/// Store the exit rows of a block (derived rows, in block order).
pub(crate) fn put_asset_exits(
    connection: &Connection,
    rows: &[AssetExitRow],
) -> Result<(), DatabaseError> {
    let mut insert = connection.prepare_cached(
        "INSERT INTO asset_exits (transaction_id, height, sequence, asset_id, sender, amount, memo) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    for row in rows {
        insert
            .execute(rusqlite::params![
                row.transaction_id.as_slice(),
                i64::from(row.height),
                i64::from(row.sequence),
                row.asset_id.as_slice(),
                row.sender.as_slice(),
                amount_blob(row.amount).as_slice(),
                row.memo.as_slice(),
            ])
            .map_err(|error| constraint("asset_exits", "an exit is stored once", error))?;
    }
    Ok(())
}

/// Store the escrow index rows of the entries a block opened (derived rows).
pub(crate) fn put_escrow_index(
    connection: &Connection,
    rows: &[EscrowIndexRow],
) -> Result<(), DatabaseError> {
    const T: &str = "escrow_index";
    let mut insert = connection.prepare_cached(
        "INSERT INTO escrow_index (escrow_id, kind, asset_id, sender, recipient, amount, \
         opened_height, opened_transaction, state, closed_height, closed_transaction, secret) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    for row in rows {
        insert
            .execute(rusqlite::params![
                row.escrow_id.as_slice(),
                i64::from(row.kind),
                row.asset_id.as_slice(),
                row.sender.as_slice(),
                row.recipient.as_slice(),
                amount_blob(row.amount).as_slice(),
                i64::from(row.opened_height),
                row.opened_transaction.as_slice(),
                i64::from(row.state),
                row.closed_height.map(i64::from),
                row.closed_transaction.as_ref().map(<[u8; 32]>::as_slice),
                row.secret.as_ref().map(<[u8; 32]>::as_slice),
            ])
            .map_err(|error| constraint(T, "an entry is indexed once", error))?;
    }
    Ok(())
}

/// Close open escrow entries in the index, with the block that closes them: each must be open.
pub(crate) fn close_escrow_index(
    connection: &Connection,
    closes: &[EscrowClose],
) -> Result<(), DatabaseError> {
    const T: &str = "escrow_index";
    let mut update = connection.prepare_cached(
        "UPDATE escrow_index SET state = ?2, closed_height = ?3, closed_transaction = ?4, \
         secret = ?5 WHERE escrow_id = ?1 AND state = 0",
    )?;
    for close in closes {
        if close.state == 0 {
            return Err(invalid(T, "an entry is closed as claimed or refunded"));
        }
        let changed = update
            .execute(rusqlite::params![
                close.escrow_id.as_slice(),
                i64::from(close.state),
                i64::from(close.closed_height),
                close.closed_transaction.as_slice(),
                close.secret.as_ref().map(<[u8; 32]>::as_slice),
            ])
            .map_err(|error| constraint(T, "an entry is closed with a valid state", error))?;
        if changed != 1 {
            return Err(invalid(T, "an entry that is not open is closed"));
        }
    }
    Ok(())
}

/// A refused insert: a constraint is a row that contradicts the others, any other failure is
/// SQLite's.
fn constraint(table: &'static str, detail: &str, error: rusqlite::Error) -> DatabaseError {
    if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
        invalid(table, detail)
    } else {
        DatabaseError::from(error)
    }
}

pub(crate) fn delete_state(connection: &Connection) -> Result<(), DatabaseError> {
    // The applied milestone entries and the decided recovery records at or below the stored tip
    // stay: the next start compares them with the configured ones before it replays.
    connection.execute_batch(
        "DELETE FROM undo; DELETE FROM balances; DELETE FROM accounts; DELETE FROM names;
         DELETE FROM validators; DELETE FROM key_index; DELETE FROM supply;
         DELETE FROM round_state; DELETE FROM chain_state; DELETE FROM rounds;
         DELETE FROM round_keys; DELETE FROM missed_blocks;
         DELETE FROM asset_exits; DELETE FROM asset_index; DELETE FROM asset_records;
         DELETE FROM asset_layer; DELETE FROM escrow_index; DELETE FROM escrow_entries;
         DELETE FROM milestone_entries
             WHERE height > (SELECT COALESCE(MAX(height), 0) FROM blocks);
         DELETE FROM recovery_decisions
             WHERE height > (SELECT COALESCE(MAX(height), 0) FROM blocks);
         DELETE FROM finality_changes;",
    )?;
    Ok(())
}

pub(crate) fn delete_milestone_entries(connection: &Connection) -> Result<(), DatabaseError> {
    connection.execute("DELETE FROM milestone_entries", [])?;
    Ok(())
}

pub(crate) fn put_meta(
    connection: &Connection,
    meta: &ChainMeta,
    activation: Option<u32>,
) -> Result<(), DatabaseError> {
    if meta.schema_version != crate::sealing::version(activation) {
        return Err(invalid(
            "meta",
            "the schema version is not the one this build writes",
        ));
    }
    if let Some(stored) = read::meta(connection)? {
        if stored != *meta {
            return Err(invalid(
                "meta",
                "the store belongs to another chain or state format",
            ));
        }
        return Ok(());
    }
    let mut insert =
        connection.prepare_cached("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)")?;
    let pairs = [
        ("schema_version", meta.schema_version.to_string()),
        ("chain_id", meta.chain_id.to_string()),
        ("genesis_id", hex32(&meta.genesis_id)),
        ("state_format", meta.state_format.to_string()),
    ];
    for (key, value) in &pairs {
        insert.execute([*key, value.as_str()])?;
    }
    Ok(())
}

pub(crate) fn put_milestone_entry(
    connection: &Connection,
    row: &MilestoneEntryRow,
) -> Result<(), DatabaseError> {
    if tip(connection)?.is_none_or(|(height, _)| i64::from(row.height) > height) {
        return Err(invalid(
            "milestone_entries",
            "an entry is recorded above the stored tip",
        ));
    }
    connection
        .prepare_cached(
            "INSERT OR REPLACE INTO milestone_entries (height, digest) VALUES (?1, ?2)",
        )?
        .execute(rusqlite::params![
            i64::from(row.height),
            row.digest.as_slice()
        ])?;
    Ok(())
}

pub(crate) fn put_recovery_decision(
    connection: &Connection,
    row: &RecoveryRow,
) -> Result<(), DatabaseError> {
    if tip(connection)?.is_none_or(|(height, _)| i64::from(row.height) > height) {
        return Err(invalid(
            "recovery_decisions",
            "a decision is recorded above the stored tip",
        ));
    }
    connection
        .prepare_cached(
            "INSERT OR REPLACE INTO recovery_decisions (round, set_id, record_hash, outcome, height)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(rusqlite::params![
            i64::from(row.round),
            i64::from(row.set_id),
            row.record_hash.as_slice(),
            if row.applied { 1i64 } else { 2i64 },
            i64::from(row.height),
        ])?;
    Ok(())
}

pub(crate) fn put_finality_change(
    connection: &Connection,
    row: &FinalityChangeRow,
) -> Result<(), DatabaseError> {
    let round: Option<i64> = connection
        .prepare_cached("SELECT round FROM round_state WHERE id = 1")?
        .query_row([], |stored| stored.get(0))
        .optional()?;
    if round.is_none_or(|round| i64::from(row.effect_round) > round) {
        return Err(invalid(
            "finality_changes",
            "a set change is recorded for a round the store has not reached",
        ));
    }
    connection
        .prepare_cached(
            "INSERT OR REPLACE INTO finality_changes
             (effect_round, election_height, leaving, entering, entrant_key_id, sequence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?
        .execute(rusqlite::params![
            i64::from(row.effect_round),
            i64::from(row.election_height),
            row.leaving.as_slice(),
            row.entering.as_slice(),
            row.entrant_key_id.as_slice(),
            i64::from(row.sequence),
        ])?;
    Ok(())
}

pub(crate) fn put_validator_version(
    connection: &Connection,
    row: &ValidatorVersionRow,
) -> Result<(), DatabaseError> {
    connection
        .prepare_cached(
            "INSERT OR REPLACE INTO validator_versions (validator, round, version) VALUES (?1, ?2, ?3)",
        )?
        .execute(rusqlite::params![
            row.validator.as_slice(),
            i64::from(row.round),
            row.version.as_str()
        ])?;
    Ok(())
}
