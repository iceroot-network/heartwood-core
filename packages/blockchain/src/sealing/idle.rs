//! Always re-enter the inbox between two maintenance actions.
use super::{ChainRead, MARGIN, Maintenance};
use crate::{BlockProcess, ChainRules, NodeFatal, runtime::Runtime};
use std::time::Duration;
use tokio::time::Instant;

const SLOW: Duration = Duration::from_millis(50);
const BACKOFF: Duration = Duration::from_secs(8);

pub(crate) struct Idle {
    pub(crate) due: Instant,
    maintenance: Maintenance,
    derived: bool,
    report: Instant,
    last: Duration,
    proof_change: Instant,
    deferred: u64,
}

fn next_wait(
    result: Result<bool, String>,
    elapsed: Duration,
    next_derived: bool,
) -> Result<Duration, NodeFatal> {
    Ok(match result {
        Err(error) if error == heartwood_database::DatabaseError::Busy.to_string() => BACKOFF,
        Err(error) => return Err(NodeFatal::Internal(format!("history maintenance: {error}"))),
        Ok(_) if elapsed > SLOW => elapsed
            .saturating_mul(10)
            .clamp(Duration::from_millis(500), BACKOFF),
        Ok(true) => Duration::from_millis(5),
        Ok(false) if !next_derived => Duration::from_millis(20),
        Ok(false) => Duration::from_millis(500),
    })
}

fn slack(now_ms: i64, epoch: i64, seconds: u16) -> bool {
    let span = i64::from(seconds).saturating_mul(1000);
    let elapsed = now_ms.saturating_sub(epoch.saturating_mul(1000));
    elapsed >= 0
        && span > 2000
        && elapsed
            .checked_rem(span)
            .is_some_and(|at| span.saturating_sub(at) > 2000)
}

fn capacity(total: u64, free: u64, size: u64, tip: u32, seconds: u16) -> bool {
    if total == 0 || free > total || seconds == 0 || tip == 0 {
        return false;
    }
    // Budget two full stores on a shared volume, two WALs, checkpoint and transient writes.
    let per_day = size
        .saturating_mul(86_400)
        .checked_div(u64::from(tip))
        .and_then(|n| n.checked_div(u64::from(seconds)))
        .unwrap_or(u64::MAX);
    let growth = per_day.max(95_890_410).saturating_mul(28);
    let reserve = (2u64 << 30).max(total.div_ceil(20)).max(growth);
    free > reserve.saturating_add(512 << 20)
}

/// Filesystem blocks consumed by the main file and both sidecars in bytes.
fn allocation(path: &std::path::Path) -> [Option<u64>; 3] {
    use std::os::unix::fs::MetadataExt;
    ["", "-wal", "-shm"].map(|suffix| {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        std::fs::metadata(file)
            .ok()
            .map(|m| m.blocks().saturating_mul(512))
    })
}

impl Idle {
    pub(crate) fn new(maintenance: Maintenance) -> Self {
        let now = Instant::now();
        Self {
            due: now,
            maintenance,
            derived: false,
            report: now,
            last: Duration::ZERO,
            proof_change: now,
            deferred: 0,
        }
    }

    pub(crate) fn run<R: ChainRules, P: BlockProcess>(
        &mut self,
        node: &mut Runtime<R, P>,
    ) -> Result<(), NodeFatal> {
        let start = Instant::now();
        let queue = start.saturating_duration_since(self.due).as_micros();
        self.due = start
            .checked_add(Duration::from_millis(500))
            .unwrap_or(start);
        let f = node.state.finalized_height().unwrap_or(0);
        let tip = node.state.height();
        let seconds = node.rules.milestones().at(tip).block_time.unwrap_or(0);
        let db = node.store.database();
        if node.session.is_some()
            || node.floor.pending().is_some()
            || !node.floor.enforced()
            || node
                .anchor
                .as_ref()
                .is_some_and(|a| a.written() < f || !matches!(a.owed(), Ok((None, None))))
            || !slack(node.clock.now_ms(), node.epoch_seconds, seconds)
            || db.activation().is_none_or(|at| at > f)
        {
            return Ok(());
        }
        let path = db
            .store_path()
            .ok_or_else(|| NodeFatal::Internal("missing history store path".into()))?;
        let size = path.metadata().map_or(u64::MAX, |m| m.len());
        let (total, free) = node.rules.history_volume(path).unwrap_or((0, 0));
        let enough = capacity(total, free, size, tip, seconds);
        if start >= self.report {
            let cursor = db
                .seal_cursor()
                .map_err(|e| NodeFatal::Internal(e.to_string()))?
                .unwrap_or(0);
            let target = f.saturating_sub(MARGIN);
            let lag = target.saturating_sub(cursor);
            let covered = self.maintenance.covered();
            let id = db
                .block_id_at(f)
                .map_err(|e| NodeFatal::Internal(e.to_string()))?
                .ok_or_else(|| NodeFatal::Internal("missing finalized block".into()))?;
            let id = crate::finality_anchor::hex(&id);
            let age = start.saturating_duration_since(self.proof_change).as_secs();
            let deferred = self.deferred;
            let allocated = allocation(path);
            let wal = db.log_bytes();
            let reclaim = &self.maintenance.reclaim;
            let commit = self.maintenance.commit;
            heartwood_kernel::info!(
                "Sealed history F={f} id={id} target={target} covered={covered} proof_age_s={age} backoffs={deferred} cursor={cursor} lag={lag} queue_us={queue} unit_us={} db={size} allocated={allocated:?} wal={wal} available={free} commit_us={commit:?} reclaim={reclaim:?}",
                self.last.as_micros()
            );
            if !enough {
                heartwood_kernel::warning!("History maintenance deferred for disk capacity");
            }
            self.report = start.checked_add(Duration::from_secs(60)).unwrap_or(start);
        }
        if !enough || !slack(node.clock.now_ms(), node.epoch_seconds, seconds) {
            return Ok(());
        }
        let covered = self.maintenance.covered();
        let result = if self.derived {
            node.observer.idle(db)
        } else {
            self.maintenance
                .turn(node.store.database_mut(), &node.rules, f)
        };
        self.derived = !self.derived;
        self.last = start.elapsed();
        if self.maintenance.covered() != covered {
            self.proof_change = start;
        }
        let wait = next_wait(result, self.last, self.derived)?;
        if self.last > SLOW || wait == BACKOFF {
            self.deferred = self.deferred.saturating_add(1);
        }
        let end = Instant::now();
        self.due = end.checked_add(wait).unwrap_or(end);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wait_after_a_maintenance_unit() {
        let ms = Duration::from_millis;
        assert_eq!(next_wait(Ok(true), ms(5), true).unwrap(), ms(5));
        assert_eq!(next_wait(Ok(true), SLOW, false).unwrap(), ms(5));
        assert_eq!(next_wait(Ok(false), ms(1), true).unwrap(), ms(500));
        assert_eq!(next_wait(Ok(false), ms(1), false).unwrap(), ms(20));
        let busy = heartwood_database::DatabaseError::Busy.to_string();
        assert_eq!(next_wait(Err(busy), ms(60), true).unwrap(), BACKOFF);
        assert!(next_wait(Err("failed".into()), ms(60), false).is_err());
        for (elapsed, wait) in [
            (60, 600),
            (117, 1170),
            (400, 4000),
            (800, 8000),
            (1000, 8000),
        ] {
            assert_eq!(next_wait(Ok(true), ms(elapsed), true).unwrap(), ms(wait));
        }
        assert_eq!(next_wait(Ok(false), ms(60), false).unwrap(), ms(600));
        assert_eq!(next_wait(Ok(true), Duration::MAX, false).unwrap(), BACKOFF);
    }

    #[test]
    fn no_margin_for_unknown_or_low_capacity_or_a_close_slot() {
        assert!(!capacity(0, 0, 0, 1, 8));
        assert!(!capacity(100 << 30, 5 << 30, 1 << 20, 10000, 8));
        assert!(!capacity(100 << 30, 30 << 30, 10 << 30, 10000, 8));
        assert!(capacity(100 << 30, 10 << 30, 1 << 20, 10000, 8));
        assert!(!slack(6000, 0, 8));
        assert!(slack(5999, 0, 8));
        assert!(!slack(0, 0, 0));
    }
}
