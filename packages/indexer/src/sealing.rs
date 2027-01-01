//! The derived file is always second. An observer commit is not evidence of a primary
//! commit. On a configured network only the durable primary cursor can release bytes.
use std::path::{Path, PathBuf};
use std::time::Duration;

use heartwood_blockchain::sealing::{self, ChainRead, Database, Reclaim, StoredBlock};
use heartwood_crypto::Milestones;
use heartwood_crypto::transactions::TxRules;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::writer::{BlockRecord, IndexError, Tip, id_of, pinned_of};

mod body;
pub(crate) use body::{Body, Row};

#[cfg(test)]
pub(crate) mod tests;

/// The `user_version` of an index with sealed history: schema version 8 with the sealed tables (it
/// was 7 over schema version 6). The stopped upgrade of the database crate reads the same number.
pub(crate) const VERSION: u32 = sealing::SEALED_INDEX_VERSION;
pub(crate) use heartwood_crypto::managers::config::SEALING_HEIGHT;

fn corrupt(error: impl std::fmt::Display) -> IndexError {
    IndexError::Corrupt(error.to_string())
}

fn ensure(ok: bool, reason: &str) -> Result<(), IndexError> {
    if ok { Ok(()) } else { Err(corrupt(reason)) }
}

fn primary_path(path: &Path) -> Result<PathBuf, IndexError> {
    path.parent()
        .and_then(Path::parent)
        .map(|data| data.join("database").join("blockchain.db"))
        .ok_or_else(|| corrupt("the index has no chain data directory"))
}

/// Check this before even creating the index file, independently of the updater.
/// An index of an earlier version is refused first, whatever the primary's version: it is not
/// converted, but cleared and built again.
pub(crate) fn primary_first(path: &Path, activation: u32) -> Result<(), IndexError> {
    if path.is_file() {
        let index = crate::reader::read_only(path)?;
        let found: u32 = index.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if (1..crate::schema::SCHEMA_VERSION).contains(&found) {
            let (file, found) = (path.to_path_buf(), found.to_string());
            return Err(IndexError::SchemaVersion {
                file,
                found,
                expected: VERSION,
            });
        }
    }
    let db = crate::reader::read_only(&primary_path(path)?)?;
    let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    ensure(
        version == sealing::PRIMARY_VERSION,
        "upgrade the primary before the index",
    )?;
    let stored: u32 = db.query_row(
        "SELECT activation FROM seal_line WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    ensure(
        stored == activation && activation != 0,
        "different primary sealing height",
    )
}

pub(crate) fn attach_primary(
    db: &Connection,
    path: &Path,
    activation: u32,
) -> Result<(), IndexError> {
    primary_first(path, activation)?;
    let primary = primary_path(path)?;
    let filename = primary
        .to_str()
        .ok_or_else(|| corrupt("invalid chain path"))?;
    // Both databases are opened read only. No write relies on cross-file atomicity.
    db.execute("ATTACH DATABASE ?1 AS chain", [filename])?;
    ensure(db.is_readonly("chain")?, "writable primary attachment")
}

pub(crate) fn install(db: &Connection, activation: u32) -> Result<(), IndexError> {
    db.execute_batch(sealing::INDEX_SCHEMA_STEP)?;
    db.execute(
        "INSERT INTO seal_line (singleton, activation, through, last_id)
                VALUES (1, ?1, 0, coalesce((SELECT value FROM meta WHERE key='ceremony_id'),zeroblob(32)))",
        [activation],
    )?;
    db.pragma_update(None, "user_version", VERSION)?;
    Ok(())
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Line {
    through: u32,
    last: [u8; 32],
}

fn line(db: &Connection, activation: u32) -> Result<Line, IndexError> {
    let result = db.query_row(
        "SELECT through, last_id FROM seal_line WHERE singleton=1 AND activation=?1",
        [activation],
        |r| {
            Ok(Line {
                through: r.get(0)?,
                last: r.get(1)?,
            })
        },
    )?;
    let expected = if result.through == 0 {
        Some(pinned_of(db)?.map_or([0; 32], |pin| pin.ceremony_id))
    } else {
        id_of(db, result.through)?
    };
    ensure(expected == Some(result.last), "stale index seal cursor")?;
    Ok(result)
}

pub(crate) fn verify(db: &Connection, activation: u32) -> Result<(), IndexError> {
    let cursor = line(db, activation)?;
    let bad: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM blocks b LEFT JOIN block_witnesses w USING(height)
          WHERE b.storage_tag NOT IN (0,1,2) OR (b.height=1 AND b.storage_tag<>0)
          OR ((b.height BETWEEN 2 AND ?1) <> (b.storage_tag=2))
          OR (b.storage_tag <> 1 AND w.height IS NOT NULL))
          OR EXISTS(SELECT 1 FROM transactions t JOIN blocks b USING(height)
          WHERE (size_known=0 AND (t.size<>0 OR b.storage_tag<>2))
          OR (size_known=1 AND t.size<=0) OR size_known NOT IN (0,1))
          OR EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
        [cursor.through],
        |r| r.get(0),
    )?;
    ensure(!bad, "inconsistent index history layout")
}

/// Pin the index snapshot first and the durable chain second. In particular a newly
/// committed observer tip is unavailable until the primary also holds that id.
pub(crate) fn matched(
    db: &Connection,
    activation: u32,
    tip: Option<Tip>,
) -> Result<bool, IndexError> {
    if crate::writer::meta_of(db, REBUILD)?.is_some() {
        return Ok(false);
    }
    let index = line(db, activation)?;
    let (primary, last): (u32, [u8; 32]) = db.query_row(
        "SELECT through,last_id FROM chain.seal_line WHERE singleton=1 AND activation=?1",
        [activation],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let Some(tip) = tip else {
        return Ok(primary == 0);
    };
    let Some(pin) = pinned_of(db)? else {
        return Ok(false);
    };
    let found: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM chain.blocks WHERE height=?1 AND id=?2)
          AND EXISTS(SELECT 1 FROM chain.blocks WHERE height=1 AND id=?3 AND previous_block=?4)
          AND ((?5=0 AND ?6=?4) OR EXISTS(SELECT 1 FROM chain.blocks WHERE height=?5 AND id=?6))
          AND EXISTS(SELECT 1 FROM chain.meta WHERE key='chain_id' AND value=?7)",
        params![
            tip.height,
            tip.id,
            pin.genesis_hash,
            pin.ceremony_id,
            primary,
            last,
            pin.chain_id.to_string()
        ],
        |r| r.get(0),
    )?;
    Ok(found && index.through <= primary)
}

pub(crate) fn cursors(db: &Connection) -> Result<(u32, u32), IndexError> {
    Ok(db.query_row(
        "SELECT i.through,p.through FROM main.seal_line i, chain.seal_line p
                     WHERE i.singleton=1 AND p.singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

pub(crate) fn guard_revert(
    db: &Connection,
    activation: u32,
    height: u32,
) -> Result<(), IndexError> {
    ensure(
        height >= line(db, activation)?.through,
        "cannot revert sealed index history",
    )
}

pub(crate) fn split_block(
    block: &BlockRecord,
    rules: &TxRules,
) -> Result<sealing::Split, IndexError> {
    let rows = block
        .transactions
        .iter()
        .map(|tx| tx.bytes.clone())
        .collect::<Vec<_>>();
    let split = sealing::split(&rows, rules).map_err(corrupt)?;
    ensure(
        rows.len() == split.rows.len(),
        "wrong split index transaction count",
    )?;
    Ok(split)
}

pub(crate) fn write_split(
    db: &Connection,
    height: u32,
    split: &sealing::Split,
) -> Result<(), IndexError> {
    ensure(
        db.execute(
            "UPDATE blocks SET storage_tag=1 WHERE height=? AND storage_tag=0",
            [height],
        )? == 1,
        "split block changed",
    )?;
    if let Some(bytes) = &split.vector {
        ensure(
            db.execute(
                "INSERT INTO block_witnesses(height,bytes) VALUES(?,?)",
                params![height, bytes],
            )? == 1,
            "split vector changed",
        )?;
    }
    Ok(())
}

pub(crate) fn check_height(db: &Connection, activation: u32) -> Result<(), IndexError> {
    line(db, activation).map(|_| ())
}

#[derive(Debug)]
pub(crate) struct Maintenance {
    pub(crate) activation: u32,
    reclaim: Reclaim,
    report: tokio::time::Instant,
}

impl Maintenance {
    pub(crate) fn new(activation: u32) -> Self {
        Self {
            activation,
            reclaim: Reclaim::default(),
            report: tokio::time::Instant::now(),
        }
    }
}

fn advance(db: &Connection, before: Line, height: u32, id: &[u8; 32]) -> Result<(), IndexError> {
    ensure(
        before.through.checked_add(1) == Some(height),
        "index cursor gap",
    )?;
    ensure(db.execute("UPDATE seal_line SET through=?1,last_id=?2 WHERE singleton=1 AND through=?3 AND last_id=?4",
        params![height,id,before.through,before.last])? == 1, "index cursor changed")
}

/// One prepared candidate. All decoding and hashing occurs without a writer lock.
struct Candidate {
    activation: u32,
    before: Line,
    height: u32,
    frame: body::Frame,
    body: Body,
}

impl Candidate {
    fn prepare(
        db: &Connection,
        activation: u32,
        primary: &StoredBlock,
        milestones: &Milestones,
    ) -> Result<Self, IndexError> {
        let before = line(db, activation)?;
        let block = &primary.block;
        let height = block.height;
        ensure(
            before.through.checked_add(1) == Some(height),
            "noncontiguous index cleanup",
        )?;
        let frame = body::Frame::read(db, height, before.through)?;
        ensure(
            frame.id == block.id
                && frame.parent == block.previous_block
                && frame.parent == before.last
                && frame.payload == block.payload_length
                && frame.root == block.payload_root
                && frame.witness == block.witness_root,
            "index block disagrees with primary",
        )?;
        let body = frame.checked(&body::rules(db, height, milestones)?, height > 1)?;
        let committed = if height == 1 {
            &frame.rows
        } else {
            &body.permanent
        };
        ensure(
            committed.len() == primary.transactions.len(),
            "primary transaction count",
        )?;
        for (position, ((bytes, id), tx)) in
            (0u32..).zip(committed.iter().zip(&frame.ids).zip(&primary.transactions))
        {
            ensure(
                *bytes == tx.bytes
                    && *id == tx.id
                    && position == tx.sequence
                    && height == tx.block_height,
                "primary transaction commitment mismatch",
            )?;
        }
        Ok(Self {
            activation,
            before,
            height,
            frame,
            body,
        })
    }

    fn commit(self, db: &mut Connection) -> Result<bool, IndexError> {
        let Self {
            activation,
            before,
            height,
            frame,
            body,
        } = self;
        let tx = match db.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(e)
                if matches!(
                    e.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e.into()),
        };
        ensure(
            line(&tx, activation)? == before
                && body::Frame::read(&tx, height, before.through)? == frame,
            "stale index candidate",
        )?;
        if height > 1 {
            ensure(
                tx.execute("DELETE FROM block_witnesses WHERE height=?1", [height])?
                    == usize::from(frame.vector.is_some()),
                "index witness changed",
            )?;
            for (position, (row, permanent)) in (0u32..).zip(body.rows.iter().zip(&body.permanent))
            {
                if !row.sealed || (frame.tag == 1 && row.size.is_some()) {
                    continue;
                }
                let size = u32::try_from(row.size.unwrap_or(0)).map_err(corrupt)?;
                ensure(
                    tx.execute(
                        "UPDATE transactions SET bytes=?1,size_known=?2,size=?3
                    WHERE height=?4 AND position=?5 AND id=?6",
                        params![
                            permanent,
                            row.size.is_some(),
                            size,
                            height,
                            position,
                            row.tx.id().0
                        ],
                    )? == 1,
                    "index transaction changed",
                )?;
            }
            ensure(
                tx.execute(
                    "UPDATE blocks SET storage_tag=2 WHERE height=?1 AND storage_tag=?2 AND id=?3",
                    params![height, frame.tag, frame.id],
                )? == 1,
                "index block changed",
            )?;
        }
        advance(&tx, before, height, &frame.id)?;
        tx.commit()?;
        Ok(true)
    }
}

impl crate::Index {
    /// Open the configured history index next to its already opened primary.
    /// Reject an unconfigured primary before creating files or changing journal modes.
    pub fn open_sealing(path: &Path, database: &Database) -> Result<Self, IndexError> {
        let activation = database
            .activation()
            .ok_or_else(|| corrupt("primary sealing is disabled"))?;
        let source = database
            .store_path()
            .ok_or_else(|| corrupt("missing primary path"))?;
        ensure(
            source.canonicalize().map_err(corrupt)?
                == primary_path(path)?.canonicalize().map_err(corrupt)?,
            "index belongs to a different primary",
        )?;
        Self::open_for(path, Some(activation))
    }

    /// Only called at the node's idle point, with the chain writer out of a chunk.
    pub(crate) fn idle(
        &mut self,
        database: &Database,
        milestones: &Milestones,
    ) -> Result<bool, IndexError> {
        let Some(history) = &self.history else {
            return Ok(false);
        };
        let activation = history.activation;
        ensure(
            database.activation() == Some(activation),
            "different primary sealing height",
        )?;
        let mut wal = self.path().as_os_str().to_owned();
        wal.push("-wal");
        let bytes = match std::fs::metadata(wal) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(corrupt(e)),
        };
        let now = tokio::time::Instant::now();
        if now >= history.report {
            let size = self.path().metadata().map_err(corrupt)?.len();
            let through = line(&self.connection, activation)?.through;
            let primary = database
                .seal_cursor()
                .map_err(corrupt)?
                .ok_or_else(|| corrupt("missing primary cursor"))?;
            let lag = primary.saturating_sub(through);
            let reclaim = &history.reclaim;
            heartwood_kernel::info!(
                "History index cursor={through} primary={primary} lag={lag} db={size} wal={bytes} reclaim={reclaim:?}"
            );
            if let Some(history) = &mut self.history {
                history.report = now.checked_add(Duration::from_secs(60)).unwrap_or(now);
            }
        }
        let db = &mut self.connection;
        let timeout: u32 = db.pragma_query_value(None, "busy_timeout", |r| r.get(0))?;
        db.busy_timeout(Duration::ZERO)?;
        let result = (|| {
            if let Some(history) = &mut self.history
                && history
                    .reclaim
                    .timed(db, bytes, &|| now.elapsed().as_micros())
                    .map_err(|error| match error {
                        // The connection is the index's: its way out is the index's too.
                        sealing::DatabaseError::Damaged(text) => IndexError::Damaged(text),
                        other => other.into(),
                    })?
            {
                return Ok(true);
            }
            let primary = database
                .seal_cursor()
                .map_err(corrupt)?
                .ok_or_else(|| corrupt("primary sealing is disabled"))?;
            let cursor = line(db, activation)?;
            ensure(cursor.through <= primary, "index cursor ahead of primary")?;
            if cursor.through == primary {
                return Ok(false);
            }
            let pin = pinned_of(db)?.ok_or_else(|| corrupt("missing index identity"))?;
            let meta = database
                .meta()
                .map_err(corrupt)?
                .ok_or_else(|| corrupt("missing primary identity"))?;
            ensure(
                pin.chain_id == meta.chain_id && pin.genesis_hash == meta.genesis_id,
                "different primary identity",
            )?;
            let height = cursor.through.saturating_add(1);
            let block = database
                .history_at(height)
                .map_err(corrupt)?
                .ok_or_else(|| corrupt("missing primary history"))?;
            ensure(
                block.sealed == (height > 1),
                "primary history not committed",
            )?;
            let candidate = {
                let snapshot = db.transaction()?;
                Candidate::prepare(&snapshot, activation, &block.stored, milestones)?
            };
            if candidate.commit(db)? {
                Ok(true)
            } else {
                Err(sealing::DatabaseError::Busy.into())
            }
        })();
        db.busy_timeout(Duration::from_millis(u64::from(timeout)))?;
        result
    }
}

/// Replay a verified sealed block straight into its permanent representation.
/// This never borrows a signature layout from the local projection.
pub(crate) fn write_replayed(
    db: &Connection,
    activation: u32,
    block: &BlockRecord,
) -> Result<(), IndexError> {
    let before = line(db, activation)?;
    ensure(
        block.height > 1 && before.last == block.previous,
        "different rebuilt parent",
    )?;
    ensure(
        db.execute(
            "UPDATE blocks SET storage_tag=2 WHERE height=?1 AND storage_tag=0 AND id=?2",
            params![block.height, block.id],
        )? == 1,
        "rebuilt block changed",
    )?;
    db.execute(
        "UPDATE transactions SET size_known=0 WHERE height=?1 AND size=0",
        [block.height],
    )?;
    advance(db, before, block.height, &block.id)
}

impl crate::Index {
    /// Locate the last shared id. Only a suffix of the derived file can be discarded.
    pub(crate) fn common(
        &mut self,
        db: &Database,
        tip: u32,
        milestones: &Milestones,
    ) -> Result<u32, IndexError> {
        let activation = self
            .history
            .as_ref()
            .ok_or_else(|| corrupt("missing sealing configuration"))?
            .activation;
        ensure(
            db.activation() == Some(activation),
            "index activation differs",
        )?;
        let pin = self
            .pinned()?
            .ok_or_else(|| corrupt("missing index identity"))?;
        let meta = db
            .meta()
            .map_err(corrupt)?
            .ok_or_else(|| corrupt("missing primary identity"))?;
        let genesis = db
            .history_at(1)
            .map_err(corrupt)?
            .ok_or_else(|| corrupt("missing genesis"))?;
        ensure(
            pin.chain_id == meta.chain_id
                && pin.genesis_hash == meta.genesis_id
                && pin.ceremony_id == genesis.stored.block.previous_block
                && db.tip_height().map_err(corrupt)? == Some(tip),
            "different primary identity or tip",
        )?;
        let cursor = line(self.connection(), activation)?;
        let primary = db
            .seal_cursor()
            .map_err(corrupt)?
            .ok_or_else(|| corrupt("missing primary cursor"))?;
        ensure(cursor.through <= primary, "index cursor ahead of primary")?;
        let mut common = 0;
        if let Some(held) = self.tip()? {
            common = held.height.min(tip);
            while common > 0 {
                let id = db
                    .block_id_at(common)
                    .map_err(corrupt)?
                    .ok_or_else(|| corrupt("missing primary block"))?;
                if self.id_at(common)? == Some(id) {
                    break;
                }
                common = common.saturating_sub(1);
            }
            ensure(
                common >= cursor.through && common > 0,
                "no verified common index prefix",
            )?;
            if common < held.height {
                self.revert_to(common)?;
            }
        }
        // An interrupted cleanup can leave a valid full row below the primary cursor.
        // Check all physical rows on open and bring the cursor up to the common prefix
        // before a rebuild has to append an already-sealed block to it.
        for h in 1..=common {
            let stored = db
                .history_at(h)
                .map_err(corrupt)?
                .ok_or_else(|| corrupt("missing primary history"))?;
            if h > cursor.through && h <= primary && common < primary {
                ensure(
                    Candidate::prepare(self.connection(), activation, &stored.stored, milestones)?
                        .commit(&mut self.connection)?,
                    "index busy during rebuild",
                )?;
                continue;
            }
            let frame = body::Frame::read(self.connection(), h, cursor.through)?;
            let block = &stored.stored.block;
            ensure(
                frame.id == block.id
                    && frame.parent == block.previous_block
                    && frame.payload == block.payload_length
                    && frame.root == block.payload_root
                    && frame.witness == block.witness_root,
                "index history differs from primary",
            )?;
            let body = frame.checked(
                &body::rules(self.connection(), h, milestones)?,
                stored.sealed,
            )?;
            ensure(
                body.rows.len() == stored.stored.transactions.len(),
                "index history count differs",
            )?;
            for (at, (row, tx)) in body
                .rows
                .iter()
                .zip(&stored.stored.transactions)
                .enumerate()
            {
                let raw = if stored.sealed {
                    body.permanent
                        .get(at)
                        .ok_or_else(|| corrupt("missing permanent transaction"))?
                        .as_slice()
                } else {
                    row.tx.bytes()
                };
                ensure(
                    raw == tx.bytes && row.tx.id().0 == tx.id,
                    "index history row differs from primary",
                )?;
            }
        }
        Ok(common)
    }

    pub(crate) fn replayed_genesis(&mut self, db: &Database) -> Result<(), IndexError> {
        let Some(config) = &self.history else {
            return Err(corrupt("missing index configuration"));
        };
        let Some(primary) = db.seal_cursor().map_err(corrupt)? else {
            return Err(corrupt("missing primary cursor"));
        };
        if primary == 0 {
            return Ok(());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let before = line(&tx, config.activation)?;
        let id = id_of(&tx, 1)?.ok_or_else(|| corrupt("missing index genesis"))?;
        ensure(
            db.block_id_at(1).map_err(corrupt)? == Some(id),
            "different primary genesis",
        )?;
        advance(&tx, before, 1, &id)?;
        Ok(tx.commit()?)
    }
}

// A replay visitor may write several complete heights before verification of the
// final tail finishes. A restart must repeat that verification, even at equal tips.
const REBUILD: &str = "history_rebuild";
impl crate::Index {
    pub(crate) fn begin_rebuild(&self, behind: bool) -> Result<bool, IndexError> {
        if !behind && crate::writer::meta_of(self.connection(), REBUILD)?.is_none() {
            return Ok(false);
        }
        self.connection()
            .execute("INSERT OR IGNORE INTO meta VALUES(?1,x'01')", [REBUILD])?;
        Ok(true)
    }

    pub(crate) fn finish_rebuild(&self) -> Result<(), IndexError> {
        ensure(
            self.connection()
                .execute("DELETE FROM meta WHERE key=?1", [REBUILD])?
                == 1,
            "rebuild marker changed",
        )
    }
}
