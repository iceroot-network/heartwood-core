//! A new history file or an explicitly upgraded one. Opening an existing v4 file
//! never promotes it to v5.
use super::{MARGIN, PRIMARY_VERSION, rows::bad};
use crate::{DatabaseError, connection, read};
use rusqlite::{Connection, TransactionBehavior};

pub(super) const HISTORY: &str = include_str!("history.sql");

pub(super) fn install(c: &Connection, activation: u32) -> Result<(), DatabaseError> {
    c.execute_batch(HISTORY)?;

    c.execute_batch("CREATE TABLE seal_finality(singleton INTEGER PRIMARY KEY CHECK(singleton=1), height INTEGER NOT NULL, id BLOB NOT NULL CHECK(length(id)=32)) STRICT; INSERT INTO seal_finality VALUES(1,0,zeroblob(32)); CREATE TABLE seal_proof(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        finalized INTEGER NOT NULL, anchor BLOB NOT NULL CHECK(length(anchor)=32),
        coverage INTEGER NOT NULL, covered_id BLOB NOT NULL CHECK(length(covered_id)=32),
        milestone BLOB NOT NULL CHECK(length(milestone)=32)
    ) STRICT;
    INSERT INTO seal_proof VALUES(1,0,zeroblob(32),0,zeroblob(32),zeroblob(32));")?;
    c.execute(
        "INSERT INTO seal_line VALUES(1,?1,0,coalesce((SELECT previous_block FROM blocks WHERE height=1),zeroblob(32)))",
        [activation],
    )?;
    c.execute(
        "UPDATE meta SET value=?1 WHERE key='schema_version'",
        [PRIMARY_VERSION.to_string()],
    )?;
    c.pragma_update(None, "user_version", PRIMARY_VERSION)?;
    Ok(())
}

pub(crate) fn open(c: &mut Connection, height: u32) -> Result<(), DatabaseError> {
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| {
        r.get::<_, u32>(0)
    })? == 0
        && tx.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))? == 0
    {
        tx.execute_batch(connection::SCHEMA)?;
        install(&tx, height)?;
    }
    check_schema(&tx, height)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn check_schema(c: &Connection, height: u32) -> Result<(), DatabaseError> {
    let v: u32 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if v != PRIMARY_VERSION {
        return Err(bad("a stopped primary-first store upgrade is required"));
    }
    if let Some(table) = connection::missing_table(c)? {
        return Err(DatabaseError::MissingTable { table, version: v });
    }
    let actual: u32 = c.query_row(
        "SELECT activation FROM seal_line WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if height == 0 || actual != height || read::meta(c)?.is_some_and(|m| m.schema_version != v) {
        return Err(bad("history configuration mismatch"));
    }
    check_line(c, height)
}

pub(crate) fn cursor(c: &Connection) -> Result<u32, DatabaseError> {
    Ok(
        c.prepare_cached("SELECT through FROM seal_line WHERE singleton=1")?
            .query_row([], |r| r.get(0))?,
    )
}

pub(crate) fn guard_rollback(c: &Connection, height: u32) -> Result<(), DatabaseError> {
    let floor:u32=c.query_row("SELECT MAX(finalized,height) FROM seal_proof JOIN seal_finality USING(singleton) WHERE singleton=1",[],|r|r.get(0))?;
    if height < floor {
        return Err(bad("rollback below durable seal anchor"));
    }
    Ok(())
}

pub(super) fn check_line(c: &Connection, height: u32) -> Result<(), DatabaseError> {
    let valid:bool=c.query_row("SELECT
        (through=0 AND last_id=coalesce((SELECT previous_block FROM blocks WHERE height=1),zeroblob(32)) AND coverage=0 AND finalized=0)
        OR (through>0 AND through<=finalized-?1 AND finalized>=?2 AND through<=coverage AND coverage<=finalized
        AND EXISTS (SELECT 1 FROM blocks WHERE height=through AND id=last_id)
        AND EXISTS (SELECT 1 FROM blocks WHERE height=finalized AND id=anchor)
        AND EXISTS (SELECT 1 FROM blocks WHERE height=coverage AND id=covered_id)
        AND EXISTS (SELECT 1 FROM milestone_entries WHERE height=?2 AND digest=milestone))
        FROM seal_line JOIN seal_proof USING(singleton) WHERE singleton=1", [MARGIN,height],|r|r.get(0))?;
    let durable:bool=c.query_row("SELECT (f.height=0 AND f.id=zeroblob(32) AND p.finalized=0) OR
        (f.height>=p.finalized AND EXISTS (SELECT 1 FROM blocks b WHERE b.height=f.height AND b.id=f.id))
        FROM seal_finality f JOIN seal_proof p USING(singleton) WHERE singleton=1",[],|r|r.get(0))?;
    if !valid || !durable {
        return Err(bad("invalid cursor or proof anchor"));
    }
    Ok(())
}

pub(crate) fn validate(c: &Connection, height: u32) -> Result<(), DatabaseError> {
    check_schema(c, height)?;
    let invalid: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM blocks b CROSS JOIN seal_line l
        WHERE b.storage_tag NOT IN (0,1,2) OR (b.height=1 AND b.storage_tag<>0)
        OR (b.storage_tag=2)<>(b.height>1 AND b.height<=l.through)
        OR (b.storage_tag<>1 AND EXISTS(SELECT 1 FROM block_witnesses w WHERE w.height=b.height)))",
        [],
        |r| r.get(0),
    )?;
    if invalid {
        return Err(bad("noncontiguous history or surplus vector"));
    }
    for h in 1..=read::tip_height(c)?.unwrap_or(0) {
        super::materialize(
            c,
            read::block_at(c, h)?.ok_or_else(|| bad("missing block"))?,
        )?;
    }
    Ok(())
}
