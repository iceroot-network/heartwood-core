//! The read side of the index: read-only connections for the routes.
//!
//! The writer holds the one write connection of the index file ([`crate::writer::Index`]). The
//! routes never use it: they read through a [`Reader`], a small pool of connections opened
//! read-only on the same file (WAL mode lets them read while the writer commits). One request is
//! one read transaction ([`Reader::read`]), so everything an answer holds comes from the same
//! committed height, whatever the writer saves meanwhile. A connection cannot write: it is opened
//! with the read-only flag and `query_only`, and the schema is checked when the reader is opened.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde_json::{Map, Value};

use crate::schema::SCHEMA_VERSION;
use crate::writer::{IndexError, Status, Tip, status_of, tip_of};

/// The most connections a reader keeps open at once.
pub const MAX_CONNECTIONS: usize = 4;

/// How long a read waits for a connection when every one is in use.
pub const WAIT: Duration = Duration::from_secs(5);

/// How long one read may run before SQLite is told to stop it. The request answers
/// `unavailable` and the connection goes back to the pool, so a scan over a large index cannot
/// keep every connection for as long as it takes.
pub const READ_BUDGET: Duration = Duration::from_secs(10);

/// How many SQLite virtual machine steps pass between two looks at the clock.
const STEPS_PER_LOOK: i32 = 2_000;

/// The most totals a reader remembers for one tip.
const COUNT_ENTRIES: usize = 256;

/// The totals of searches at one indexed tip, so a repeated search counts its range once per block.
#[derive(Debug, Default)]
struct Counts {
    tip: Option<(u32, [u8; 32])>,
    totals: HashMap<String, u64>,
}

/// The most computed answers a reader remembers.
const ANSWER_ENTRIES: usize = 16;

/// One computed answer: empty until the first request that asked for it has computed it, and the
/// lock is held meanwhile, so a second request for the same answer waits for it.
type Cell = Arc<Mutex<Option<Map<String, Value>>>>;

/// The connections of a reader: the idle ones and how many are open in all.
#[derive(Debug, Default)]
struct Pool {
    idle: Vec<Connection>,
    open: usize,
}

/// Read-only connections on an index file.
#[derive(Debug)]
pub struct Reader {
    path: PathBuf,
    pool: Mutex<Pool>,
    freed: Condvar,
    /// Connections are opened while fewer than this many are open.
    limit: usize,
    /// How long one read may run.
    budget: Duration,
    /// The totals counted at the newest tip seen.
    counts: Mutex<Counts>,
    /// The answers of routes that measure, by the block they were read at and the request.
    answers: Mutex<HashMap<String, Cell>>,
}

/// What a request reads: one read transaction on the index, at the indexed tip it started at.
pub struct Snapshot<'a> {
    /// The connection, inside a read transaction.
    pub connection: &'a Connection,
    /// The indexed tip the transaction sees, none for an empty index.
    pub tip: Option<Tip>,
}

/// Refuse an incompatible history before opening the node's writable chain store.
/// A missing or empty index will be initialized later under the writer lock.
pub fn check_existing(path: &Path) -> Result<(), IndexError> {
    if path.try_exists().map_err(|error| IndexError::Directory {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })? {
        crate::writer::empty_index(&read_only(path)?, path)?;
    }
    Ok(())
}

fn read_only(path: &Path) -> Result<Connection, IndexError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(Duration::from_millis(5000))?;
    connection.pragma_update(None, "query_only", true)?;
    Ok(connection)
}

/// A read-only connection to an existing index of this version.
pub(crate) fn open_read_only(path: &Path) -> Result<Connection, IndexError> {
    let connection = read_only(path)?;
    if crate::writer::empty_index(&connection, path)? {
        return Err(IndexError::SchemaVersion {
            file: path.to_path_buf(),
            found: "0".to_owned(),
            expected: SCHEMA_VERSION,
        });
    }
    Ok(connection)
}

impl Reader {
    /// A reader of the index file at `path`, which must exist and hold the schema this indexer
    /// reads. At most `limit` connections (1 to [`MAX_CONNECTIONS`]) are open at once.
    pub fn open(path: &Path, limit: usize) -> Result<Reader, IndexError> {
        let reader = Reader {
            path: path.to_path_buf(),
            pool: Mutex::new(Pool::default()),
            freed: Condvar::new(),
            limit: limit.clamp(1, MAX_CONNECTIONS),
            budget: READ_BUDGET,
            counts: Mutex::new(Counts::default()),
            answers: Mutex::new(HashMap::new()),
        };
        // One connection now, so a file that is not an index of this version is refused at the
        // start and not at the first request.
        let first = reader.connect()?;
        let mut pool = reader.lock();
        pool.idle.push(first);
        pool.open = 1;
        drop(pool);
        Ok(reader)
    }

    /// The most connections this reader opens at once.
    pub fn connections(&self) -> usize {
        self.limit
    }

    /// The index file the reader reads.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The total `count` computes for the search `key`, remembered for the tip the snapshot reads
    /// (its height and id): the same search at the same tip is counted once, whoever asks, and a
    /// new tip starts the memory again. A total that fails is not remembered, and a read of an
    /// older tip than the newest seen is counted every time. The answer of a search is the same
    /// with or without the memory: a total is a function of the key and the tip.
    pub fn cached_count<E>(
        &self,
        tip: Tip,
        key: String,
        count: impl FnOnce() -> Result<u64, E>,
    ) -> Result<u64, E> {
        let at = (tip.height, tip.id);
        {
            let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
            match counts.tip {
                Some((height, _)) if height > at.0 => return count(),
                Some(current) if current == at => {
                    if let Some(total) = counts.totals.get(&key) {
                        return Ok(*total);
                    }
                }
                _ => {
                    counts.tip = Some(at);
                    counts.totals.clear();
                }
            }
        }
        let total = count()?;
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.tip == Some(at) && counts.totals.len() < COUNT_ENTRIES {
            counts.totals.insert(key, total);
        }
        Ok(total)
    }

    /// The answer `compute` makes for the request `key` read at the block `at`, remembered: the
    /// same request at the same block is computed once, and a request that comes while the first
    /// is being computed waits for it and takes its answer. An answer that fails is not remembered.
    /// Only for an answer that is a function of the block and the request (the measurements are).
    /// At most 16 answers are kept; the memory starts again when it is full.
    pub fn cached_answer<E>(
        &self,
        at: Tip,
        key: &str,
        compute: impl FnOnce() -> Result<Map<String, Value>, E>,
    ) -> Result<Map<String, Value>, E> {
        let key = format!("{}|{:?}|{key}", at.height, at.id);
        let cell = {
            let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
            if answers.len() >= ANSWER_ENTRIES && !answers.contains_key(&key) {
                answers.clear();
            }
            Arc::clone(answers.entry(key).or_default())
        };
        let mut held = cell.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(answer) = held.as_ref() {
            return Ok(answer.clone());
        }
        let answer = compute()?;
        *held = Some(answer.clone());
        Ok(answer)
    }

    /// The same reader with another time for one read (the default is [`READ_BUDGET`]).
    #[must_use]
    pub fn with_budget(mut self, budget: Duration) -> Reader {
        self.budget = budget;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connect(&self) -> Result<Connection, IndexError> {
        open_read_only(&self.path)
    }

    /// A connection: an idle one, a new one while the pool is below its limit, or one that comes
    /// back within [`WAIT`]; none when none does.
    fn take(&self) -> Result<Option<Connection>, IndexError> {
        let now = Instant::now();
        let deadline = now.checked_add(WAIT).unwrap_or(now);
        let mut pool = self.lock();
        loop {
            if let Some(connection) = pool.idle.pop() {
                return Ok(Some(connection));
            }
            if pool.open < self.limit {
                // Counted before the file is opened, so two requests cannot both take the last
                // place; given back if the open fails.
                pool.open = pool.open.saturating_add(1);
                drop(pool);
                return match self.connect() {
                    Ok(connection) => Ok(Some(connection)),
                    Err(error) => {
                        let mut pool = self.lock();
                        pool.open = pool.open.saturating_sub(1);
                        self.freed.notify_one();
                        Err(error)
                    }
                };
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            pool = self
                .freed
                .wait_timeout(pool, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Run `read` on a snapshot of the index. `None` when every connection stayed in use for
    /// [`WAIT`] (the caller answers `unavailable`). The connection goes back to the pool
    /// afterwards, also when `read` fails or panics.
    pub fn read<T>(
        &self,
        read: impl FnOnce(&Snapshot<'_>) -> Result<T, IndexError>,
    ) -> Result<Option<T>, IndexError> {
        let Some(connection) = self.take()? else {
            return Ok(None);
        };
        let mut lease = Lease {
            reader: self,
            connection: Some(connection),
        };
        let Some(connection) = lease.connection.as_mut() else {
            return Ok(None);
        };
        // SQLite stops the statement that is running when the budget is spent; the read fails
        // with an interrupt, which the routes answer as `unavailable`.
        let started = Instant::now();
        let budget = self.budget;
        connection.progress_handler(STEPS_PER_LOOK, Some(move || started.elapsed() > budget))?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let tip = tip_of(&transaction)?;
        let snapshot = Snapshot {
            connection: &transaction,
            tip,
        };
        read(&snapshot).map(Some)
    }

    /// The status `/indexer/status` reports, read on its own snapshot.
    pub fn status(&self) -> Result<Option<Status>, IndexError> {
        self.read(|snapshot| status_of(snapshot.connection))
    }
}

/// A connection on loan from the pool; it goes back when the read ends, however it ends.
struct Lease<'a> {
    reader: &'a Reader,
    connection: Option<Connection>,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        // The budget of the read that ended does not carry over to the next one.
        let _ = connection.progress_handler(0, None::<fn() -> bool>);
        let mut pool = self.reader.lock();
        // A connection that is not between transactions cannot be reused; the pool opens another
        // on demand.
        if connection.is_autocommit() {
            pool.idle.push(connection);
        } else {
            pool.open = pool.open.saturating_sub(1);
        }
        drop(pool);
        self.reader.freed.notify_one();
    }
}
