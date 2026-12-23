//! The checks a node runs on every start (`ChainRead::integrity`): SQLite's own quick check and
//! its foreign-key check, then what the tables promise each other. They read indexes and
//! aggregates, never a state record, so the cost grows with the number of blocks, not with the
//! size of the state; the digest of the state at the tip is checked by `heartwood-state` when it
//! imports the records.

use rusqlite::Connection;

use crate::errors::DatabaseError;
use crate::read;
use crate::records::IntegrityReport;

/// A count query; a non-zero answer is a problem described by `problem`.
fn expect_zero(
    connection: &Connection,
    report: &mut IntegrityReport,
    sql: &str,
    problem: &str,
) -> Result<(), DatabaseError> {
    let count: i64 = connection.query_row(sql, [], |row| row.get(0))?;
    if count != 0 {
        report.problems.push(format!("{problem} ({count})"));
    }
    Ok(())
}

pub(crate) fn integrity(
    connection: &Connection,
    activation: Option<u32>,
) -> Result<IntegrityReport, DatabaseError> {
    let mut report = IntegrityReport::default();

    let quick: Vec<String> = connection
        .prepare("PRAGMA quick_check(5)")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<_, _>>()?;
    if quick != ["ok"] {
        report
            .problems
            .push(format!("SQLite quick check: {}", quick.join("; ")));
    }
    let foreign: i64 = connection
        .prepare("PRAGMA foreign_key_check")?
        .query_map([], |_| Ok(()))?
        .count()
        .try_into()
        .unwrap_or(i64::MAX);
    if foreign != 0 {
        report
            .problems
            .push(format!("rows without their parent row ({foreign})"));
    }

    // The chain: heights 1 to the tip without a gap, each block naming its parent, the clock
    // moving forward, and each block's transactions as many as it counts.
    let (count, low, high): (i64, Option<i64>, Option<i64>) = connection.query_row(
        "SELECT COUNT(*), MIN(height), MAX(height) FROM blocks",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if count != 0 && (low != Some(1) || high != Some(count)) {
        report.problems.push(format!(
            "the blocks are not heights 1 to the tip without a gap ({count} blocks, heights {low:?} to {high:?})"
        ));
    }
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM blocks b JOIN blocks p ON p.height = b.height - 1 \
         WHERE b.previous_block <> p.id",
        "blocks that do not name their parent",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM blocks b JOIN blocks p ON p.height = b.height - 1 \
         WHERE b.timestamp <= p.timestamp",
        "blocks that are not later than their parent",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM blocks b WHERE b.number_of_transactions <> \
         (SELECT COUNT(*) FROM transactions t WHERE t.block_height = b.height)",
        "blocks whose transaction rows differ from their count",
    )?;

    // The state records describe the stored chain. Whether each record reads back is the state
    // crate's check on import; here only that the tables belong together.
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM chain_state) AND \
         (EXISTS (SELECT 1 FROM accounts) OR EXISTS (SELECT 1 FROM validators) OR \
          EXISTS (SELECT 1 FROM key_index) OR EXISTS (SELECT 1 FROM names) OR \
          EXISTS (SELECT 1 FROM supply) OR EXISTS (SELECT 1 FROM round_state)))",
        "state records without a chain record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM chain_state c WHERE NOT EXISTS (SELECT 1 FROM supply) \
         OR NOT EXISTS (SELECT 1 FROM round_state)",
        "a chain record without a supply record or a round record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM chain_state c WHERE NOT EXISTS \
         (SELECT 1 FROM blocks b WHERE b.height = c.height AND b.id = c.block_id)",
        "a chain record that names a block that is not stored",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM balances b WHERE NOT EXISTS \
         (SELECT 1 FROM accounts a WHERE a.address = b.address)",
        "balance rows of an account that has no record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM names n WHERE NOT EXISTS \
         (SELECT 1 FROM accounts a WHERE a.address = n.holder)",
        "names whose holder has no account record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM validators v WHERE NOT EXISTS \
         (SELECT 1 FROM accounts a WHERE a.address = v.account)",
        "validator records whose account has no record",
    )?;
    // The asset tables (version 4): an index row belongs to an asset record, an exit row to an
    // indexed asset, and records to the layer's marker.
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM asset_index i WHERE NOT EXISTS \
         (SELECT 1 FROM asset_records r WHERE r.asset_id = i.asset_id)",
        "asset index rows of an asset that has no record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM asset_exits e WHERE NOT EXISTS \
         (SELECT 1 FROM asset_index i WHERE i.asset_id = e.asset_id)",
        "asset exit rows of an asset that has no index row",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT 1 WHERE EXISTS (SELECT 1 FROM asset_records) \
         AND NOT EXISTS (SELECT 1 FROM asset_layer))",
        "asset records without the asset layer's marker",
    )?;
    // The escrow tables (version 4): an open index row has its entry record and every entry
    // record an open index row; records go with the layers' marker (one record for both layers).
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM escrow_index i WHERE i.state = 0 AND NOT EXISTS \
         (SELECT 1 FROM escrow_entries e WHERE e.escrow_id = i.escrow_id)",
        "open escrow index rows without an entry record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM escrow_entries e WHERE NOT EXISTS \
         (SELECT 1 FROM escrow_index i WHERE i.escrow_id = e.escrow_id AND i.state = 0)",
        "escrow entry records without an open index row",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT 1 WHERE EXISTS (SELECT 1 FROM escrow_entries) \
         AND NOT EXISTS (SELECT 1 FROM asset_layer))",
        "escrow entry records without the layers' marker",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT round FROM rounds GROUP BY round \
         HAVING MAX(position) <> COUNT(*) - 1)",
        "rounds whose seats are not numbered from 0 without a gap",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM rounds r WHERE r.round > (SELECT s.round FROM round_state s)",
        "seated lists of rounds after the stored round",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT round FROM round_keys GROUP BY round \
         HAVING MAX(position) <> COUNT(*) - 1)",
        "key tables whose seats are not numbered from 0 without a gap",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT k.round FROM round_keys k GROUP BY k.round \
         HAVING COUNT(*) <> (SELECT COUNT(*) FROM rounds r WHERE r.round = k.round))",
        "key tables with another number of seats than the seated list of their round",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM round_keys k WHERE k.round > (SELECT s.round FROM round_state s)",
        "key tables of rounds after the stored round",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT round, key_id FROM round_keys GROUP BY round, key_id \
         HAVING COUNT(*) > 1)",
        "key tables that seat a key twice",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT 1 FROM rounds WHERE NOT EXISTS (SELECT 1 FROM round_state))",
        "seated lists without a round record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT 1 FROM round_keys WHERE NOT EXISTS (SELECT 1 FROM round_state))",
        "key tables without a round record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM missed_blocks m WHERE m.height > (SELECT MAX(height) FROM blocks)",
        "missed slots above the stored tip",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM milestone_entries m WHERE m.height > (SELECT MAX(height) FROM blocks)",
        "milestone entries above the stored tip",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM recovery_decisions r WHERE r.height > (SELECT MAX(height) FROM blocks)",
        "recovery decisions above the stored tip",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM recovery_decisions a JOIN recovery_decisions b \
         ON a.round < b.round AND a.height > b.height",
        "recovery decisions out of round order",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM finality_changes f \
         WHERE f.effect_round > COALESCE((SELECT round FROM round_state), 0)",
        "set changes of a round above the round record",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM finality_changes f WHERE EXISTS (SELECT 1 FROM rounds r \
         WHERE r.round = f.effect_round AND r.validator = f.leaving) \
         OR (EXISTS (SELECT 1 FROM rounds r WHERE r.round = f.effect_round) \
         AND NOT EXISTS (SELECT 1 FROM rounds r \
         WHERE r.round = f.effect_round AND r.validator = f.entering))",
        "set changes whose seats the stored list of their round does not hold",
    )?;
    expect_zero(
        connection,
        &mut report,
        "SELECT COUNT(*) FROM (SELECT COUNT(*) AS n, MIN(height) AS low, MAX(height) AS high \
         FROM undo) WHERE n > 0 AND high - low + 1 <> n",
        "undo records that do not cover consecutive heights",
    )?;

    // The chain's identity.
    match read::meta(connection) {
        Ok(Some(meta)) if meta.schema_version != crate::sealing::version(activation) => {
            report.problems.push(format!(
                "the meta table names schema version {}",
                meta.schema_version
            ));
        }
        Ok(_) => {}
        Err(DatabaseError::CorruptRow { detail, .. }) => report.problems.push(detail),
        Err(other) => return Err(other),
    }
    if let Some(height) = activation {
        crate::sealing::validate(connection, height)?;
    }
    Ok(report)
}
