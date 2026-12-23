//! Bounded, zero-wait physical maintenance of one mapped SQLite store.
use crate::DatabaseError;
use rusqlite::{Connection, ErrorCode};
use std::time::Duration;

pub(super) const WAL_WARNING: u64 = 64 * 1024 * 1024;
const RESERVE: u64 = 8 * 1024 * 1024;

/// Checkpoint observations and the short history needed for the two-sample rule.
#[derive(Debug, Default)]
pub struct Reclaim {
    samples: u8,
    skip: u8,
    trim: bool,
    drained: bool,
    /// Last observed free page count.
    pub free: u64,
    /// Last observed total page count.
    pub pages: u64,
    /// Frames still pending after the last passive checkpoint.
    pub pending: i64,
    /// Last checkpoint elapsed microseconds.
    pub checkpoint_us: u128,
    /// Number of checkpoints held by readers or another writer.
    pub busy: u64,
    /// Successful bounded vacuum calls.
    pub trims: u64,
    /// Largest observed WAL length in bytes.
    pub peak_wal: u64,
}

pub(super) fn zero_wait<T>(
    c: &mut Connection,
    work: impl FnOnce(&mut Connection) -> Result<T, DatabaseError>,
) -> Result<T, DatabaseError> {
    let ms: u32 = c.pragma_query_value(None, "busy_timeout", |r| r.get(0))?;
    c.busy_timeout(Duration::ZERO)?;
    let result = work(c);
    c.busy_timeout(Duration::from_millis(u64::from(ms)))?;
    result
}

pub(super) fn busy(e: rusqlite::Error) -> DatabaseError {
    match e.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => DatabaseError::Busy,
        _ => e.into(),
    }
}

impl Reclaim {
    /// True when this turn is spent. Always yield between a checkpoint and a trim.
    pub fn turn(&mut self, c: &mut Connection, wal_bytes: u64) -> Result<bool, DatabaseError> {
        self.timed(c, wal_bytes, &|| 0)
    }

    /// Run one bounded turn with a monotonic microsecond clock for checkpoint telemetry.
    pub fn timed(
        &mut self,
        c: &mut Connection,
        wal_bytes: u64,
        now: &dyn Fn() -> u128,
    ) -> Result<bool, DatabaseError> {
        self.peak_wal = self.peak_wal.max(wal_bytes);
        let high = wal_bytes >= WAL_WARNING;
        if self.skip > 0 && !high && !self.trim && self.pending == 0 {
            self.skip -= 1;
            return Ok(false);
        }
        zero_wait(c, |c| {
            let page: u32 = c.pragma_query_value(None, "page_size", |r| r.get(0))?;
            let reserve = RESERVE.div_ceil(u64::from(page.max(1)));
            let free = |db: &Connection| {
                db.pragma_query_value(None, "freelist_count", |r| {
                    r.get::<_, u32>(0).map(u64::from)
                })
            };
            let mapped = c.pragma_query_value(None, "auto_vacuum", |r| r.get::<_, u32>(0))? == 2;
            if self.trim && mapped && !high {
                let now = free(c)?;
                if now >= self.free && now > reserve {
                    let n = now.saturating_sub(reserve).min(32);
                    {
                        let mut statement = c
                            .prepare(&format!("PRAGMA incremental_vacuum({n})"))
                            .map_err(busy)?;
                        let mut rows = statement.query([]).map_err(busy)?;
                        while rows.next().map_err(busy)?.is_some() {}
                    }
                    self.trims = self.trims.saturating_add(1);
                    self.free = free(c)?;
                    self.trim = self.free > reserve && self.free < now;
                    return Ok(true);
                }
                self.trim = false;
                self.samples = 0;
            }
            // A complete passive checkpoint can leave a large, recyclable WAL file.
            // Permit one small write to restart it, never while frames are still pinned.
            if high && std::mem::take(&mut self.drained) && self.pending == 0 {
                if wal_bytes > crate::LogPolicy::default().limit_bytes {
                    let blocked: i64 = c
                        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
                        .map_err(busy)?;
                    if blocked != 0 {
                        return Err(DatabaseError::Busy);
                    }
                    return Ok(true);
                }
                return Ok(false);
            }
            let start = now();
            let (blocked, frames, copied): (i64, i64, i64) = c
                .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .map_err(busy)?;
            self.checkpoint_us = now().saturating_sub(start);
            self.pending = frames.saturating_sub(copied);
            if blocked != 0 || self.pending != 0 || frames < 0 {
                self.busy = self.busy.saturating_add(1);
                self.samples = 0;
                self.trim = false;
                self.drained = false;
                return Err(DatabaseError::Busy);
            }
            self.drained = high;
            let current = free(c)?;
            self.pages =
                c.pragma_query_value(None, "page_count", |r| r.get::<_, u32>(0).map(u64::from))?;
            self.samples = if mapped && current > reserve.saturating_mul(2) && current >= self.free
            {
                self.samples.saturating_add(1)
            } else {
                0
            };
            self.free = current;
            self.trim = self.samples >= 2;
            self.skip = 32;
            Ok(true)
        })
    }
}

impl crate::Database {
    /// One idle checkpoint or trim on the primary writer.
    pub fn reclaim(
        &mut self,
        policy: &mut Reclaim,
        now: &dyn Fn() -> u128,
    ) -> Result<bool, DatabaseError> {
        if self.activation.is_none() {
            return Ok(false);
        }
        let wal = self.log_bytes();
        policy.timed(&mut self.connection, wal, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_checkpoint_and_busy_trim_leave_the_writer_timeout_intact() {
        let dir = std::env::temp_dir().join(format!("trim-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("database");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch(
            "PRAGMA auto_vacuum=INCREMENTAL;PRAGMA journal_mode=WAL;PRAGMA busy_timeout=5000;
        CREATE TABLE pad (b BLOB);
        WITH RECURSIVE x(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM x WHERE n<5500)
        INSERT INTO pad SELECT zeroblob(4096) FROM x;",
        )
        .unwrap();
        let other = Connection::open(&path).unwrap();
        other
            .execute_batch("BEGIN;SELECT * FROM pad LIMIT 1;")
            .unwrap();
        c.execute_batch("DELETE FROM pad;").unwrap();
        let mut policy = Reclaim::default();
        assert_eq!(policy.turn(&mut c, WAL_WARNING), Err(DatabaseError::Busy));
        assert!(policy.pending > 0);
        other.execute_batch("COMMIT").unwrap();
        assert!(policy.turn(&mut c, 0).unwrap());
        policy.skip = 0;
        assert!(policy.turn(&mut c, 0).unwrap());
        let before = policy.free;
        assert!(policy.trim);
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert_eq!(policy.turn(&mut c, 0), Err(DatabaseError::Busy));
        assert_eq!(
            c.pragma_query_value(None, "busy_timeout", |r| r.get::<_, u32>(0))
                .unwrap(),
            5000
        );
        other.execute_batch("ROLLBACK").unwrap();
        assert!(policy.turn(&mut c, 0).unwrap());
        assert_eq!(before - policy.free, 32);
        assert_eq!(policy.trims, 1);
        drop((c, other));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
