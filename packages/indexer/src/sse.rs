//! The event stream of `indexer.md` section 4 (`GET /api/events`): what is sent, in what order,
//! and how a client resumes.
//!
//! The stream is read from the saved log (`stream_events`), which the writer fills in the same
//! commit as the block's data, so an event can only be read after the data it names is saved. A
//! waiting stream wakes on [`crate::Index::subscribe`], which the writer sets after the commit.
//!
//! This module has no transport. [`Subscription`] gives the frames of a client that has resumed
//! (the text of each server-sent event, `id:`, `event:` and `data:` lines and the empty line) and
//! the keepalive comment when the stream was idle; the route that serves `GET /api/events` writes
//! them to the response, with the `text/event-stream` and `no-cache` headers.
//!
//! A [`Subscription`] reads through an [`EventReader`] of its own, or through the [`SharedEvents`]
//! of a server: one connection to the index for all of its streams, with the events read at one
//! save served to every stream that waits for them. The server uses the shared one, so a stream
//! costs no connection and the number of streams is a number of sockets. The route that serves
//! clients bounds how many streams it opens and closes a stream when its client goes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use heartwood_primitives::{Address, Hrp};
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;
use tokio::sync::watch;

use crate::schema::SCHEMA_VERSION;
use crate::writer::{IndexError, epoch_of, hex, read32};

/// How long the stream may be idle before a keepalive comment is sent (section 4; PROVISIONAL).
pub const KEEPALIVE: Duration = Duration::from_secs(15);

/// The comment line sent when the stream has been idle for [`KEEPALIVE`].
pub const KEEPALIVE_FRAME: &str = ": keepalive\n\n";

/// The most events read from the log in one step.
pub const BATCH: usize = 500;

/// The blockchain name in a network identifier.
const BLOCKCHAIN: &str = "iceroot";

/// What the frames name: the network and how to write times and addresses. The route holds these
/// (the indexer's file does not).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendering {
    /// The network's name in `network_identifier`.
    pub network: String,
    /// The network epoch as Unix seconds: a block's time is seconds after it.
    pub epoch_seconds: u32,
    /// The prefix of address texts.
    pub hrp: Hrp,
}

/// Why a resume point was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResumeError {
    /// The `Last-Event-ID` header or the `after` parameter is not a number.
    #[error("the event id to resume from is not a number")]
    NotANumber,
}

/// Why an `epoch` parameter was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EpochError {
    /// The value holds a character that is not a hexadecimal digit.
    #[error("the stream epoch is not hexadecimal")]
    NotHex,
    /// The value is not 16 digits long.
    #[error("the stream epoch is not 16 digits")]
    Length,
}

/// What a request says about the stream epoch (`indexer.md` section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochRequest {
    /// No `epoch` parameter: served as before, with no `hello` and no check.
    Absent,
    /// An empty `epoch`: the client holds none yet; it gets `hello` and no check.
    Unknown,
    /// The epoch the client holds.
    Named(u64),
}

/// The `epoch` query parameter, as sent. The value is empty or 16 lowercase hexadecimal digits,
/// the form the stream writes; a digit outside `0-9a-f` is [`EpochError::NotHex`] (as in the API's
/// other hexadecimal fields), then a length other than 16 is [`EpochError::Length`].
pub fn epoch_request(epoch: Option<&str>) -> Result<EpochRequest, EpochError> {
    let Some(value) = epoch else {
        return Ok(EpochRequest::Absent);
    };
    if value.is_empty() {
        return Ok(EpochRequest::Unknown);
    }
    if !value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(EpochError::NotHex);
    }
    if value.len() != 16 {
        return Err(EpochError::Length);
    }
    u64::from_str_radix(value, 16)
        .map(EpochRequest::Named)
        .map_err(|_| EpochError::NotHex)
}

/// A stream epoch as text: 16 lowercase hexadecimal digits.
pub fn epoch_text(epoch: u64) -> String {
    format!("{epoch:016x}")
}

/// The id to resume from, from the `Last-Event-ID` header and the `after` query parameter. The
/// header wins when both are present; an empty value counts as absent (what a client that has
/// seen nothing sends: PROVISIONAL, the specification is silent). A number too large for 64 bits
/// is a number newer than the newest event (`u64::MAX`). `Ok(None)` starts at the newest event.
pub fn resume_point(
    last_event_id: Option<&str>,
    after: Option<&str>,
) -> Result<Option<u64>, ResumeError> {
    let given = [last_event_id, after]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty());
    given
        .map(|value| {
            if value.bytes().all(|byte| byte.is_ascii_digit()) {
                Ok(value.parse::<u64>().unwrap_or(u64::MAX))
            } else {
                Err(ResumeError::NotANumber)
            }
        })
        .transpose()
}

/// The five events the stream sends from the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A block was applied and saved.
    BlockApplied,
    /// A block was reverted.
    BlockReverted,
    /// A transaction of an applied block.
    TransactionApplied,
    /// A transaction of a reverted block.
    TransactionReverted,
    /// A block became final (a network that enforces finality only).
    BlockFinalized,
}

impl Kind {
    /// The event's name on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::BlockApplied => "block.applied",
            Kind::BlockReverted => "block.reverted",
            Kind::TransactionApplied => "transaction.applied",
            Kind::TransactionReverted => "transaction.reverted",
            Kind::BlockFinalized => "block.finalized",
        }
    }

    fn from_name(name: &str) -> Option<Kind> {
        [
            Kind::BlockApplied,
            Kind::BlockReverted,
            Kind::TransactionApplied,
            Kind::TransactionReverted,
            Kind::BlockFinalized,
        ]
        .into_iter()
        .find(|kind| kind.name() == name)
    }

    const fn is_block(self) -> bool {
        matches!(self, Kind::BlockApplied | Kind::BlockReverted)
    }

    const fn is_transaction(self) -> bool {
        matches!(self, Kind::TransactionApplied | Kind::TransactionReverted)
    }
}

/// The transaction an event names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionPart {
    /// The transaction's id.
    pub id: [u8; 32],
    /// Its place in the block.
    pub position: u32,
    /// The operation's type name.
    pub type_name: String,
    /// The sender's account.
    pub sender: [u8; 32],
}

/// One event of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The event's id: from 1, no gaps.
    pub id: u64,
    /// What happened.
    pub kind: Kind,
    /// The block's height.
    pub height: u32,
    /// The block's id.
    pub block_id: [u8; 32],
    /// The block's time in seconds after the network epoch.
    pub timestamp: u32,
    /// The number of transactions of the block (block events only).
    pub transactions: u32,
    /// The transaction (transaction events only).
    pub transaction: Option<TransactionPart>,
}

/// A JSON string literal.
fn json_string(text: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(text.len().saturating_add(2));
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Event {
    /// The one-line JSON of the event's data.
    pub fn data(&self, rendering: &Rendering) -> String {
        let network = format!(
            "{{\"blockchain\":\"{BLOCKCHAIN}\",\"network\":{}}}",
            json_string(&rendering.network)
        );
        let block = format!(
            "{{\"index\":{},\"hash\":\"{}\"}}",
            self.height,
            hex(&self.block_id)
        );
        if self.kind == Kind::BlockFinalized {
            return format!("{{\"network_identifier\":{network},\"block_identifier\":{block}}}");
        }
        match &self.transaction {
            None => {
                let unix_ms = u64::from(rendering.epoch_seconds)
                    .saturating_add(u64::from(self.timestamp))
                    .saturating_mul(1000);
                format!(
                    "{{\"network_identifier\":{network},\"block_identifier\":{block},\
                     \"timestamp\":{unix_ms},\"number_of_transactions\":{}}}",
                    self.transactions
                )
            }
            Some(part) => format!(
                "{{\"network_identifier\":{network},\"block_identifier\":{block},\
                 \"transaction_identifier\":{{\"hash\":\"{}\"}},\"position\":{},\
                 \"type_name\":{},\"sender\":{}}}",
                hex(&part.id),
                part.position,
                json_string(&part.type_name),
                json_string(&Address::from_bytes(part.sender).to_text(rendering.hrp))
            ),
        }
    }

    /// The event as the text of a server-sent event.
    pub fn frame(&self, rendering: &Rendering) -> String {
        format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            self.id,
            self.kind.name(),
            self.data(rendering)
        )
    }
}

/// The `reset` event: no id, the retained range of the log.
pub fn reset_frame(oldest: u64, newest: u64) -> String {
    format!("event: reset\ndata: {{\"oldest_id\":{oldest},\"newest_id\":{newest}}}\n\n")
}

/// The `hello` event: no id, the file's epoch and the retained range of the log (0 and 0 while it
/// is empty, as in `reset`).
pub fn hello_frame(epoch: u64, oldest: u64, newest: u64) -> String {
    format!(
        "event: hello\ndata: {{\"epoch\":\"{}\",\"oldest_id\":{oldest},\"newest_id\":{newest}}}\n\n",
        epoch_text(epoch)
    )
}

/// A read-only connection to the index file for the stream.
#[derive(Debug)]
pub struct EventReader {
    connection: Connection,
    activation: Option<u32>,
}

impl EventReader {
    /// Open the index file at `path` for reading. A file that is not an index of this version is
    /// refused.
    pub fn open(path: &Path) -> Result<EventReader, IndexError> {
        Self::open_for(path, crate::sealing::SEALING_HEIGHT)
    }

    pub(crate) fn open_for(
        path: &Path,
        activation: Option<u32>,
    ) -> Result<EventReader, IndexError> {
        let connection = crate::reader::open_read_only(path, activation)?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let tables: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'
             AND name IN ('stream_events', 'meta', 'blocks')",
            [],
            |row| row.get(0),
        )?;
        if tables != 3 {
            return Err(IndexError::SchemaVersion {
                file: path.to_path_buf(),
                found: format!("{version} (without the tables of an index)"),
                expected: if activation.is_some() {
                    crate::sealing::VERSION
                } else {
                    SCHEMA_VERSION
                },
            });
        }
        Ok(EventReader {
            connection,
            activation,
        })
    }

    fn snapshot(&self) -> Result<Option<rusqlite::Transaction<'_>>, IndexError> {
        let Some(activation) = self.activation else {
            return Ok(None);
        };
        let tx = self.connection.unchecked_transaction()?;
        let tip = crate::writer::tip_of(&tx)?;
        if !crate::sealing::matched(&tx, activation, tip)? {
            return Err(IndexError::PrimaryPending);
        }
        Ok(Some(tx))
    }

    /// The file's stream epoch.
    pub fn epoch(&self) -> Result<u64, IndexError> {
        epoch_of(&self.connection)
    }

    /// The oldest and the newest id the log holds, or `None` when it is empty.
    pub fn range(&self) -> Result<Option<(u64, u64)>, IndexError> {
        let _snapshot = self.snapshot()?;
        let range: Option<(Option<i64>, Option<i64>)> = self
            .connection
            .query_row("SELECT MIN(id), MAX(id) FROM stream_events", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        Ok(match range {
            Some((Some(oldest), Some(newest))) => {
                Some((oldest.unsigned_abs(), newest.unsigned_abs()))
            }
            _ => None,
        })
    }

    /// Up to `limit` events with an id above `after`, oldest first.
    pub fn after(&self, after: u64, limit: usize) -> Result<Vec<Event>, IndexError> {
        let _snapshot = self.snapshot()?;
        let after = i64::try_from(after).unwrap_or(i64::MAX);
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut statement = self.connection.prepare_cached(
            "SELECT id, name, height, block_id, timestamp, count, tx_id, position, type_name, sender
             FROM stream_events WHERE id > ?1 ORDER BY id LIMIT ?2",
        )?;
        let rows = statement.query_map(params![after, limit], |row| {
            Ok(Row {
                id: row.get(0)?,
                name: row.get(1)?,
                height: row.get(2)?,
                block_id: row.get(3)?,
                timestamp: row.get(4)?,
                count: row.get(5)?,
                tx_id: row.get(6)?,
                position: row.get(7)?,
                type_name: row.get(8)?,
                sender: row.get(9)?,
            })
        })?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?.event()?);
        }
        Ok(events)
    }
}

/// The one connection to the index that all the event streams of a server read through, and the
/// events it read at the newest save: the streams that wait at one place of the log wake together
/// when a block is saved, and the log is read once for all of them.
#[derive(Debug)]
pub struct SharedEvents {
    reader: Mutex<EventReader>,
    cache: Mutex<EventCache>,
}

/// The most distinct reads kept for one save.
const CACHED_READS: usize = 16;

/// What was read after one save (`version` is the value of the wake channel the read started at).
#[derive(Debug, Default)]
struct EventCache {
    version: u64,
    reads: HashMap<(u64, usize), Arc<Vec<Event>>>,
}

impl SharedEvents {
    /// Open the index file at `path` for the streams of a server.
    pub fn open(path: &Path) -> Result<SharedEvents, IndexError> {
        Ok(SharedEvents {
            reader: Mutex::new(EventReader::open(path)?),
            cache: Mutex::new(EventCache::default()),
        })
    }

    fn reader(&self) -> std::sync::MutexGuard<'_, EventReader> {
        self.reader.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The events after `after` (at most `limit`) for a stream that saw the wake channel at
    /// `version`. A read that started at that version or a later one is served to every stream
    /// that asks for it at that version: a save changes the version, and the reads start again.
    fn after(&self, version: u64, after: u64, limit: usize) -> Result<Arc<Vec<Event>>, IndexError> {
        {
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.version != version {
                if cache.version < version {
                    cache.version = version;
                    cache.reads.clear();
                } else {
                    // A stream that saw an older version reads for itself.
                    drop(cache);
                    return self.reader().after(after, limit).map(Arc::new);
                }
            }
            if let Some(read) = cache.reads.get(&(after, limit)) {
                return Ok(Arc::clone(read));
            }
        }
        let read = Arc::new(self.reader().after(after, limit)?);
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.version == version && cache.reads.len() < CACHED_READS {
            cache.reads.insert((after, limit), Arc::clone(&read));
        }
        Ok(read)
    }
}

/// Where a subscription reads the log from.
#[derive(Debug)]
enum Source {
    /// A connection of its own.
    Own(EventReader),
    /// The connection of a server's streams.
    Shared(Arc<SharedEvents>),
}

impl Source {
    fn epoch(&self) -> Result<u64, IndexError> {
        match self {
            Source::Own(reader) => reader.epoch(),
            Source::Shared(shared) => shared.reader().epoch(),
        }
    }

    fn range(&self) -> Result<Option<(u64, u64)>, IndexError> {
        match self {
            Source::Own(reader) => reader.range(),
            Source::Shared(shared) => shared.reader().range(),
        }
    }

    fn after(&self, version: u64, after: u64, limit: usize) -> Result<Arc<Vec<Event>>, IndexError> {
        match self {
            Source::Own(reader) => reader.after(after, limit).map(Arc::new),
            Source::Shared(shared) => shared.after(version, after, limit),
        }
    }
}

struct Row {
    id: i64,
    name: String,
    height: i64,
    block_id: Vec<u8>,
    timestamp: i64,
    count: Option<i64>,
    tx_id: Option<Vec<u8>>,
    position: Option<i64>,
    type_name: Option<String>,
    sender: Option<Vec<u8>>,
}

/// A stored number that must fit 32 bits.
fn small(value: i64, what: &str) -> Result<u32, IndexError> {
    u32::try_from(value).map_err(|_| corrupt(&format!("holds a {what} out of range")))
}

fn corrupt(what: &str) -> IndexError {
    IndexError::Corrupt(format!("an event of the stream {what}"))
}

impl Row {
    fn event(self) -> Result<Event, IndexError> {
        let kind = Kind::from_name(&self.name).ok_or_else(|| corrupt("with an unknown name"))?;
        let transaction = if !kind.is_transaction() {
            None
        } else {
            let (Some(id), Some(position), Some(type_name), Some(sender)) =
                (self.tx_id, self.position, self.type_name, self.sender)
            else {
                return Err(corrupt("names a transaction but lacks its columns"));
            };
            Some(TransactionPart {
                id: read32(&id)?,
                position: small(position, "position")?,
                type_name,
                sender: read32(&sender)?,
            })
        };
        let transactions = if kind.is_block() {
            small(
                self.count
                    .ok_or_else(|| corrupt("lacks its transaction count"))?,
                "transaction count",
            )?
        } else {
            0
        };
        Ok(Event {
            id: self.id.unsigned_abs(),
            kind,
            height: small(self.height, "height")?,
            block_id: read32(&self.block_id)?,
            timestamp: small(self.timestamp, "time")?,
            transactions,
            transaction,
        })
    }
}

/// One client's place in the stream.
#[derive(Debug)]
pub struct Subscription {
    source: Source,
    wake: watch::Receiver<u64>,
    rendering: Rendering,
    position: Position,
}

/// How far a stream has got.
#[derive(Debug, Clone)]
struct Position {
    /// The id of the last event sent (or skipped): the next frame is the one after it.
    sent: u64,
    /// The `hello` frame to send before the next event (a request that names the stream epoch).
    hello: Option<String>,
    /// A `reset` frame to send after it and before the next event.
    reset: Option<String>,
}

/// The frames due at `at`, and the position after them. Nothing is taken from `at`: a failed call
/// can be repeated and sends what it would have sent.
fn frames_after(
    source: &Source,
    version: u64,
    rendering: &Rendering,
    at: &Position,
) -> Result<(Vec<String>, Position), IndexError> {
    let events = source.after(version, at.sent, BATCH)?;
    if let Some(first) = events.first()
        && first.id > at.sent.saturating_add(1)
    {
        // The events the client still needed were pruned while it was reading.
        let (oldest, newest) = source.range()?.unwrap_or((0, 0));
        // (A reset still waiting is the same one: the client gets it once.)
        let mut frames: Vec<String> = at.hello.iter().cloned().collect();
        frames.push(reset_frame(oldest, newest));
        return Ok((
            frames,
            Position {
                sent: newest,
                hello: None,
                reset: None,
            },
        ));
    }
    let mut frames: Vec<String> = at.hello.iter().cloned().collect();
    frames.extend(at.reset.iter().cloned());
    let mut sent = at.sent;
    for event in events.iter() {
        frames.push(event.frame(rendering));
        sent = event.id;
    }
    Ok((
        frames,
        Position {
            sent,
            hello: None,
            reset: None,
        },
    ))
}

impl Subscription {
    /// Start a stream for a client that resumes from `resume` (see [`resume_point`]).
    ///
    /// - `None`: the stream starts at the newest event, which is not repeated.
    /// - `Some(n)`: events `n + 1` onwards. When event `n + 1` is no longer kept (the id is older
    ///   than the log) or `n` is newer than the newest event, the stream starts with one `reset`
    ///   event and continues after the newest event (PROVISIONAL: the newest event is not
    ///   repeated, the reset names its id). An id of 0 asks for the whole log.
    pub fn start(
        reader: EventReader,
        wake: watch::Receiver<u64>,
        rendering: Rendering,
        resume: Option<u64>,
    ) -> Result<Subscription, IndexError> {
        Subscription::start_with_epoch(reader, wake, rendering, resume, EpochRequest::Absent)
    }

    /// Start a stream for a client that resumes from `resume` and says what it holds as the stream
    /// epoch (`indexer.md` section 4). With [`EpochRequest::Absent`] this is [`Subscription::start`].
    /// Otherwise the first frame is `hello`; when the client names another epoch than the file's,
    /// a `reset` follows whatever `resume` is, and the stream continues after the newest event
    /// (PROVISIONAL: event-epoch).
    pub fn start_with_epoch(
        reader: EventReader,
        wake: watch::Receiver<u64>,
        rendering: Rendering,
        resume: Option<u64>,
        epoch: EpochRequest,
    ) -> Result<Subscription, IndexError> {
        Subscription::start_from(Source::Own(reader), wake, rendering, resume, epoch)
    }

    /// [`Subscription::start_with_epoch`] over the connection a server's streams share.
    pub fn start_shared(
        events: Arc<SharedEvents>,
        wake: watch::Receiver<u64>,
        rendering: Rendering,
        resume: Option<u64>,
        epoch: EpochRequest,
    ) -> Result<Subscription, IndexError> {
        Subscription::start_from(Source::Shared(events), wake, rendering, resume, epoch)
    }

    fn start_from(
        reader: Source,
        wake: watch::Receiver<u64>,
        rendering: Rendering,
        resume: Option<u64>,
        epoch: EpochRequest,
    ) -> Result<Subscription, IndexError> {
        let range = reader.range()?;
        let newest = range.map_or(0, |(_, newest)| newest);
        let oldest = range.map_or(0, |(oldest, _)| oldest);
        let mut hello = None;
        let mut other_epoch = false;
        if epoch != EpochRequest::Absent {
            let held = reader.epoch()?;
            hello = Some(hello_frame(held, oldest, newest));
            other_epoch = matches!(epoch, EpochRequest::Named(named) if named != held);
        }
        let (sent, reset) = match resume {
            _ if other_epoch => (newest, Some(reset_frame(oldest, newest))),
            None => (newest, None),
            Some(seen) => {
                let gone = range.is_some() && seen.saturating_add(1) < oldest;
                let ahead = seen > newest;
                if gone || ahead {
                    (newest, Some(reset_frame(oldest, newest)))
                } else {
                    (seen, None)
                }
            }
        };
        Ok(Subscription {
            source: reader,
            wake,
            rendering,
            position: Position { sent, hello, reset },
        })
    }

    /// The frames saved since the last call, without waiting: `hello` and a `reset` first when
    /// they are due, then up to [`BATCH`] events in order.
    pub fn poll(&mut self) -> Result<Vec<String>, IndexError> {
        let version = *self.wake.borrow();
        let (frames, next) = frames_after(&self.source, version, &self.rendering, &self.position)?;
        self.position = next;
        Ok(frames)
    }

    /// [`Subscription::poll`] for a stream on the shared connection, read on a blocking thread so
    /// the SQLite read does not stand on a worker of the async runtime; a subscription with a
    /// connection of its own reads inline.
    async fn poll_off_worker(&mut self) -> Result<Vec<String>, IndexError> {
        let version = *self.wake.borrow_and_update();
        let Source::Shared(events) = &self.source else {
            return self.poll();
        };
        let events = Arc::clone(events);
        let rendering = self.rendering.clone();
        let at = self.position.clone();
        let read = tokio::task::spawn_blocking(move || {
            frames_after(&Source::Shared(events), version, &rendering, &at)
        })
        .await
        .map_err(|_| IndexError::Sqlite("an event read did not finish".into()))?;
        let (frames, next) = read?;
        self.position = next;
        Ok(frames)
    }

    /// Wait until there are frames and return them; `None` when the index has closed. When
    /// nothing is saved for `idle`, the keepalive comment is returned instead. Cancelling the
    /// call loses nothing: the position moves only when frames are returned.
    pub async fn next(&mut self, idle: Duration) -> Result<Option<Vec<String>>, IndexError> {
        // The keepalive is due `idle` after the call began, whatever wakes the stream meanwhile.
        let now = tokio::time::Instant::now();
        let deadline = now
            .checked_add(idle.min(Duration::from_secs(86_400)))
            .unwrap_or(now);
        loop {
            // A change after this point is seen by `changed` below, so no save is missed.
            let frames = match self.poll_off_worker().await {
                Err(IndexError::PrimaryPending) => {
                    // There is no second wake for the primary commit. Retry without
                    // consuming this event or pinning either database meanwhile.
                    let retry = tokio::time::sleep(Duration::from_millis(50));
                    if tokio::time::timeout_at(deadline, retry).await.is_err() {
                        return Ok(Some(vec![KEEPALIVE_FRAME.to_owned()]));
                    }
                    continue;
                }
                other => other?,
            };
            if !frames.is_empty() {
                return Ok(Some(frames));
            }
            match tokio::time::timeout_at(deadline, self.wake.changed()).await {
                Err(_) => return Ok(Some(vec![KEEPALIVE_FRAME.to_owned()])),
                Ok(Err(_)) => return Ok(None),
                Ok(Ok(())) => {}
            }
        }
    }
}
