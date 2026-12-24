//! A connection's HTTP exchange and its WebSocket frames, as the reference's HTTP server and its
//! WebSocket library (`ws` 7) serve them.
//!
//! - The request head is read with the HTTP socket timeout of 2 s between reads; a head still
//!   unfinished 60 s after the connection opened gets a bare `400 Bad Request` and is ended (the
//!   server's `headersTimeout`, which the reference checks every 30 s, so it cuts at 60 to 90 s,
//!   answered by the HTTP framework's client error handler rather than Node's 408). A request
//!   that is no upgrade (no `Upgrade` header with a `Connection: upgrade` token) gets 404, which
//!   bans the caller "Not a websocket connection". An upgrade to any path but `/` is destroyed; one
//!   the WebSocket library refuses (not GET, an `Upgrade` header other than `websocket` alone, a
//!   malformed key, a version other than 8 or 13) gets 400 and is destroyed. Otherwise the
//!   WebSocket opens (echoing the first requested subprotocol, as the library does).
//! - Frames are read as the library's server reads them, messages of at most 20 MiB: each fault
//!   ends the connection with the library's error text, which the nes socket takes as its ban
//!   reason ("WebSocket" written "websocket" and ":" as " -"); an invalid UTF-8 text message or
//!   close reason ends it without a reason.
//! - Frames are written unmasked, in order, by a task of their own, which tells the session how
//!   many bytes it has written, for the heartbeat's liveness check. A socket whose unwritten bytes
//!   pass [`MAX_BACKLOG`] is dropped by its session, and so is one that closes with more than
//!   [`CLOSE_BACKLOG`] unwritten, and one with more than [`LOW_BACKLOG`] unwritten when all
//!   sockets together hold more than [`NODE_BACKLOG`]; the writes go on after the session ends for at most
//!   [`DRAIN_TIMEOUT`], or until a newer socket from the address opens, where the reference
//!   buffers without a bound.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use heartwood_kernel::Clock;
use heartwood_kernel::SystemClock;
use heartwood_kernel::timestamp::UtcDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

use crate::transport::Stream;

/// The largest message a socket takes: 20 MiB.
pub const MAX_MESSAGE: usize = 20 * 1024 * 1024;
/// The HTTP socket timeout before the upgrade.
pub const SOCKET_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the whole request head may take: the HTTP server's `headersTimeout`.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest request head read: the HTTP parser's header limit.
const MAX_HEAD: usize = 16 * 1024;
/// The largest frame length the library reads (2^53 - 1).
const MAX_LENGTH: u64 = (1 << 53) - 1;
/// The buffer capacity a frame reader keeps once a message is taken: 64 KiB, as the client's.
const KEEP_BUFFER: usize = 64 * 1024;
/// The most bytes a socket may have queued and not yet written: twice the largest message.
pub const MAX_BACKLOG: u64 = 2 * MAX_MESSAGE as u64;
/// The most unwritten reply bytes all sockets of a node hold together: 1 GiB. Past it, a socket
/// with more than [`LOW_BACKLOG`] unwritten is dropped as its next reply is queued.
pub const NODE_BACKLOG: u64 = 1024 * 1024 * 1024;
/// A socket with more unwritten bytes than this reads no new request while the node's unwritten
/// bytes pass half of its budget: the peer waits for its own replies first.
pub const LOW_BACKLOG: u64 = 1024 * 1024;
/// The fewest bytes a socket with unwritten bytes must take between two heartbeat checks (or all
/// that waited, if less): a peer that reads slower is dropped as one that reads nothing.
pub const MIN_DRAIN: u64 = 64 * 1024;
/// How long the writes may go on once the session has ended: the WebSocket library's close
/// timeout, after which it destroys the socket.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// The most unwritten bytes a socket that closes still has written, its close frame after them:
/// a peer that closes reads no more answers, so a larger backlog is dropped with the socket.
pub const CLOSE_BACKLOG: u64 = 64 * 1024;

/// The unwritten reply bytes of all the sockets of a node, with the limit they share.
#[derive(Debug)]
pub struct ReplyBudget {
    used: AtomicU64,
    limit: AtomicU64,
}

impl Default for ReplyBudget {
    fn default() -> ReplyBudget {
        ReplyBudget::new(NODE_BACKLOG)
    }
}

impl ReplyBudget {
    /// A budget of `limit` bytes.
    pub fn new(limit: u64) -> ReplyBudget {
        ReplyBudget {
            used: AtomicU64::new(0),
            limit: AtomicU64::new(limit),
        }
    }

    /// Change the limit to `limit` bytes.
    pub fn set_limit(&self, limit: u64) {
        self.limit.store(limit, Ordering::Release);
    }

    /// The bytes queued by every socket and not yet written or dropped.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// The limit, in bytes.
    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Acquire)
    }

    /// Whether the unwritten bytes are above half the limit: sockets with a large backlog read
    /// nothing new.
    pub fn pressed(&self) -> bool {
        self.used() > self.limit() / 2
    }

    /// Whether the unwritten bytes are above the limit.
    pub fn exceeded(&self) -> bool {
        self.used() > self.limit()
    }
}

/// How the HTTP exchange before the WebSocket ended.
pub enum Upgrade {
    /// The WebSocket opened.
    Open(FrameReader, FrameWriter),
    /// A request that is no upgrade, answered 404.
    NotWebSocket,
    /// The socket closed, went quiet, or its upgrade was refused.
    Failed,
}

/// The HTTP date of `unix_ms`, as the HTTP server writes it: `Mon, 28 Sep 2026 21:27:48 GMT`.
fn http_date(unix_ms: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let Some(at) = UtcDateTime::from_unix_ms(unix_ms) else {
        return String::new();
    };
    // 1970-01-01 was a Thursday.
    let day = usize::try_from(
        unix_ms
            .div_euclid(86_400_000)
            .saturating_add(4)
            .rem_euclid(7),
    )
    .unwrap_or(0);
    let month = usize::from(at.month).saturating_sub(1);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS.get(day).unwrap_or(&""),
        at.day,
        MONTHS.get(month).unwrap_or(&""),
        at.year,
        at.hour,
        at.minute,
        at.second
    )
}

/// Read the request head from `stream` and answer it; the socket's unwritten bytes count against
/// a budget of their own.
pub async fn upgrade(stream: Box<dyn Stream>) -> Upgrade {
    upgrade_with(stream, Arc::default()).await
}

/// [`upgrade`], with the socket's unwritten bytes counted against `budget`.
pub async fn upgrade_with(mut stream: Box<dyn Stream>, budget: Arc<ReplyBudget>) -> Upgrade {
    let mut buffer = Vec::new();
    let head = timeout(HEAD_TIMEOUT, async {
        loop {
            if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                return Some(at);
            }
            let read = timeout(SOCKET_TIMEOUT, stream.read_buf(&mut buffer)).await;
            if buffer.len() > MAX_HEAD || !matches!(read, Ok(Ok(1..))) {
                return None;
            }
        }
    })
    .await;
    let end = match head {
        Ok(Some(end)) => end,
        Ok(None) => return Upgrade::Failed,
        Err(_) => {
            let answer = "HTTP/1.1 400 Bad Request\r\n\r\n";
            let _ = timeout(SOCKET_TIMEOUT, stream.write_all(answer.as_bytes())).await;
            return Upgrade::Failed;
        }
    };
    let rest = buffer.split_off(end.saturating_add(4));
    buffer.truncate(end);
    let Some(head) = Head::parse(&buffer) else {
        return Upgrade::Failed;
    };
    let token = |name: &str, token: &str| {
        (head.header(name).unwrap_or_default().split(','))
            .any(|part| part.trim().eq_ignore_ascii_case(token))
    };
    if head.header("upgrade").is_none() || !token("connection", "upgrade") {
        let date = http_date(SystemClock.now_ms());
        let answer = format!(
            "HTTP/1.1 404 Not Found\r\nconnection: close\r\ncache-control: no-cache\r\n\
             content-length: 0\r\nDate: {date}\r\n\r\n"
        );
        let _ = stream.write_all(answer.as_bytes()).await;
        return Upgrade::NotWebSocket;
    }
    if head.target != "/" {
        return Upgrade::Failed;
    }
    let key = head.header("sec-websocket-key").unwrap_or_default().trim();
    let key_valid = key.len() == 24
        && key.ends_with("==")
        && (key.bytes().take(22)).all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    // The library reads the version as a JavaScript number.
    let version = head
        .header("sec-websocket-version")
        .unwrap_or_default()
        .trim();
    let version = version
        .parse::<f64>()
        .ok()
        .filter(|v| *v == 8.0 || *v == 13.0);
    let websocket = (head.header("upgrade")).is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
    if head.method != "GET" || !websocket || !key_valid || version.is_none() {
        let answer = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/html\r\n\
                      Content-Length: 11\r\n\r\nBad Request";
        let _ = stream.write_all(answer.as_bytes()).await;
        return Upgrade::Failed;
    }
    let mut answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n",
        derive_accept_key(key.as_bytes())
    );
    let protocol = head.header("sec-websocket-protocol").unwrap_or_default();
    if let Some(first) = protocol
        .split(',')
        .map(str::trim)
        .next()
        .filter(|p| !p.is_empty())
    {
        answer.push_str(&format!("Sec-WebSocket-Protocol: {first}\r\n"));
    }
    answer.push_str("\r\n");
    if stream.write_all(answer.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return Upgrade::Failed;
    }
    let (read, write) = tokio::io::split(stream);
    let reader = FrameReader {
        half: read,
        buffer: rest,
        taken: 0,
        fragmented: None,
        total: 0,
        message: Vec::new(),
        max_message: MAX_MESSAGE,
        #[cfg(test)]
        drains: 0,
    };
    Upgrade::Open(reader, FrameWriter::spawn(write, budget))
}

/// A request head: the method, the target and the headers (names in lowercase, repeated ones
/// joined with `, `).
struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn parse(bytes: &[u8]) -> Option<Head> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.split("\r\n");
        let mut parts = lines.next()?.split(' ');
        let (method, target) = (parts.next()?.to_owned(), parts.next()?.to_owned());
        if !parts.next()?.starts_with("HTTP/1.") || parts.next().is_some() {
            return None;
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(':')?;
            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
            match headers.iter_mut().find(|(known, _)| *known == name) {
                Some((_, joined)) => *joined = format!("{joined}, {value}"),
                None => headers.push((name, value.to_owned())),
            }
        }
        Some(Head {
            method,
            target,
            headers,
        })
    }

    fn header(&self, name: &str) -> Option<&str> {
        let found = self.headers.iter().find(|(known, _)| known == name);
        found.map(|(_, value)| value.as_str())
    }
}

/// What a WebSocket received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A binary message.
    Binary(Vec<u8>),
    /// A text message.
    Text,
    /// A ping frame.
    Ping,
    /// A pong frame.
    Pong,
    /// A close frame, with its code (1005 when it had none).
    Close(u16),
    /// The connection failed: with the reason the nes socket bans with, or without one (an
    /// invalid UTF-8 text message or close reason, which closes the WebSocket with 1007).
    Failed(Option<String>),
    /// The stream ended or failed.
    Ended,
}

/// The receiving side of a WebSocket.
pub struct FrameReader {
    half: ReadHalf<Box<dyn Stream>>,
    /// The bytes read; those before `taken` belong to frames already taken.
    buffer: Vec<u8>,
    taken: usize,
    /// The opcode of a fragmented message in progress.
    fragmented: Option<u8>,
    /// The lengths of the current message's frames so far.
    total: u64,
    message: Vec<u8>,
    /// The longest message taken, [`MAX_MESSAGE`] until a caller lowers it.
    max_message: usize,
    /// How often the buffer's front was drained, for the tests.
    #[cfg(test)]
    drains: u32,
}

/// A frame fault, with the library's text.
fn fault(text: &str) -> Frame {
    Frame::Failed(Some(format!("Invalid websocket frame - {text}")))
}

impl FrameReader {
    /// Take no message longer than `max` bytes from now on, checked on the declared length before
    /// the payload is read: the session holds the first message to the size of a hello until the
    /// hello is accepted. A `max` above [`MAX_MESSAGE`] is [`MAX_MESSAGE`].
    pub fn limit_messages(&mut self, max: usize) {
        self.max_message = max.min(MAX_MESSAGE);
    }

    /// The next message or control frame. Cancel safe: a frame is taken from the buffer only
    /// once it is whole.
    pub async fn next(&mut self) -> Frame {
        loop {
            let frame = match self.frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => continue,
                Err(Some(frame)) => return frame,
                Err(None) => {
                    self.compact();
                    match self.half.read_buf(&mut self.buffer).await {
                        Ok(1..) => continue,
                        _ => return Frame::Ended,
                    }
                }
            };
            return frame;
        }
    }

    /// The next frame from the buffer: a message or control frame, `None` for a fragment, or
    /// `Err(None)` when more bytes are needed.
    fn frame(&mut self) -> Result<Option<Frame>, Option<Frame>> {
        let [first, second, ..] = *self.pending() else {
            return Err(None);
        };
        let (fin, opcode, short) = (first & 0x80 != 0, first & 0x0f, second & 0x7f);
        let opcode = match opcode {
            _ if first & 0x30 != 0 => return Err(Some(fault("RSV2 and RSV3 must be clear"))),
            _ if first & 0x40 != 0 => return Err(Some(fault("RSV1 must be clear"))),
            0 => self
                .fragmented
                .ok_or_else(|| Some(fault("invalid opcode 0")))?,
            1 | 2 if self.fragmented.is_some() => {
                return Err(Some(fault(&format!("invalid opcode {opcode}"))));
            }
            1 | 2 => opcode,
            8..=10 if !fin => return Err(Some(fault("FIN must be set"))),
            8..=10 if short > 125 => {
                return Err(Some(fault(&format!("invalid payload length {short}"))));
            }
            8..=10 => opcode,
            _ => return Err(Some(fault(&format!("invalid opcode {opcode}")))),
        };
        if second & 0x80 == 0 {
            return Err(Some(fault("MASK must be set")));
        }
        let (length, at) = match short {
            126 => (u64::from(u16::from_be_bytes(self.take::<2>(2)?)), 4),
            127 => (u64::from_be_bytes(self.take::<8>(2)?), 10),
            short => (u64::from(short), 2),
        };
        if length > MAX_LENGTH {
            let text = "Unsupported websocket frame - payload length > 2^53 - 1";
            return Err(Some(Frame::Failed(Some(text.to_owned()))));
        }
        if opcode < 8 && self.total.saturating_add(length) > self.max_message as u64 {
            let text = "Max payload size exceeded";
            return Err(Some(Frame::Failed(Some(text.to_owned()))));
        }
        let mask = self.take::<4>(at)?;
        let start = at.saturating_add(4);
        let end = usize::try_from(length)
            .ok()
            .and_then(|n| start.checked_add(n));
        let Some(payload) = end.and_then(|end| self.pending().get(start..end)) else {
            return Err(None);
        };
        let payload: Vec<u8> = payload
            .iter()
            .zip(mask.iter().cycle())
            .map(|(b, m)| b ^ m)
            .collect();
        self.taken = self
            .taken
            .saturating_add(start.saturating_add(payload.len()));
        self.compact();
        if opcode >= 8 {
            return Ok(Some(control(opcode, &payload)));
        }
        if !fin && self.fragmented.is_none() {
            self.fragmented = Some(opcode);
        }
        self.total = self.total.saturating_add(length);
        self.message.extend_from_slice(&payload);
        if !fin {
            return Ok(None);
        }
        let message = std::mem::take(&mut self.message);
        (self.fragmented, self.total) = (None, 0);
        Ok(Some(match opcode {
            2 => Frame::Binary(message),
            _ if std::str::from_utf8(&message).is_ok() => Frame::Text,
            _ => Frame::Failed(None),
        }))
    }

    /// The bytes read and not yet taken as frames.
    fn pending(&self) -> &[u8] {
        self.buffer.get(self.taken..).unwrap_or_default()
    }

    /// Drop the bytes of the frames taken once they are half the buffer or more, so that the bytes
    /// moved are never more than those taken: a frame is taken by moving an offset, and a run of
    /// small frames costs no more than their bytes. The buffer is also cut back to
    /// [`KEEP_BUFFER`] when a large message leaves it larger and empty.
    fn compact(&mut self) {
        if self.taken > 0 && self.taken.saturating_mul(2) >= self.buffer.len() {
            #[cfg(test)]
            {
                self.drains += 1;
            }
            self.buffer.drain(..self.taken);
            self.taken = 0;
            if self.buffer.capacity() > KEEP_BUFFER {
                self.buffer.shrink_to(KEEP_BUFFER);
            }
        }
    }

    /// `N` bytes at `at` of the buffer, or `Err(None)` when they have not come yet.
    fn take<const N: usize>(&self, at: usize) -> Result<[u8; N], Option<Frame>> {
        let end = at.saturating_add(N);
        let bytes = self.pending().get(at..end).ok_or(None)?;
        bytes.try_into().map_err(|_| None)
    }
}

/// A control frame: a ping, a pong, or a close with a valid code and a UTF-8 reason.
fn control(opcode: u8, payload: &[u8]) -> Frame {
    match (opcode, payload) {
        (9, _) => Frame::Ping,
        (10, _) => Frame::Pong,
        (_, []) => Frame::Close(1005),
        (_, [_]) => fault("invalid payload length 1"),
        (_, [high, low, reason @ ..]) => {
            let code = u16::from_be_bytes([*high, *low]);
            let valid = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
            match (valid, std::str::from_utf8(reason)) {
                (false, _) => fault(&format!("invalid status code {code}")),
                (true, Ok(_)) => Frame::Close(code),
                (true, Err(_)) => Frame::Failed(None),
            }
        }
    }
}

/// The sending side of a WebSocket: frames queued to a task that writes them in order. Dropping
/// the writer ends the writes after the queued frames, or [`DRAIN_TIMEOUT`] later.
#[derive(Debug)]
pub struct FrameWriter {
    queue: mpsc::UnboundedSender<Vec<u8>>,
    progress: Arc<Progress>,
    /// The writing task; none once it was aborted.
    task: Option<AbortHandle>,
    /// Ready when the writing task has ended, however it ended: the timer of [`Drop`] waits on it.
    ended: Option<oneshot::Receiver<()>>,
    /// The bytes written, and those queued, at the last heartbeat check.
    checked: (AtomicU64, AtomicU64),
}

/// What the heartbeat's check finds of a socket's writes since the check before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writes {
    /// Bytes were written, of a frame still being written or of one that counts as activity.
    Active,
    /// Nothing that shows the socket active.
    Idle,
    /// Bytes waited at the check before and none was written since: the peer does not read.
    Stalled,
}

/// How far the writes are, in bytes counted from the WebSocket's opening.
#[derive(Debug)]
struct Progress {
    queued: AtomicU64,
    /// Where the last frame queued that counts as the socket's activity ends.
    activity: AtomicU64,
    /// The bytes written; `u64::MAX` once a write failed, as nothing more is written then.
    written: AtomicU64,
    /// The node's budget this socket's unwritten bytes count against.
    budget: Arc<ReplyBudget>,
    /// The part of the budget this socket holds; [`RELEASED`] once its writing task has ended.
    held: AtomicU64,
    /// Told as bytes are written, for a session that waits for its backlog to fall.
    drained: Notify,
}

/// The `held` of a socket whose writing task has ended: it holds and is charged nothing more.
const RELEASED: u64 = u64::MAX;

impl Progress {
    /// Count `bytes` queued against the budget.
    fn charge(&self, bytes: u64) {
        let charged = (self.held).try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            (held != RELEASED).then(|| held.saturating_add(bytes))
        });
        if charged.is_ok() {
            self.budget.used.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    /// Give back `bytes` of what was queued, as they are written.
    fn discharge(&self, bytes: u64) {
        let held = (self.held).try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            (held != RELEASED).then(|| held.saturating_sub(bytes))
        });
        let given = held.map_or(0, |held| held.min(bytes));
        if given > 0 {
            let _ = (self.budget.used).try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(given))
            });
        }
    }

    /// Give back everything the socket holds: its writing task has ended and drops the frames.
    fn release(&self) {
        let held = self.held.swap(RELEASED, Ordering::AcqRel);
        if held != RELEASED {
            let _ = (self.budget.used).try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_sub(held))
            });
        }
    }
}

/// Gives back a socket's budget when its writing task ends, however it ends.
struct Release(Arc<Progress>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl FrameWriter {
    fn spawn(mut half: WriteHalf<Box<dyn Stream>>, budget: Arc<ReplyBudget>) -> FrameWriter {
        let (queue, mut frames) = mpsc::unbounded_channel::<Vec<u8>>();
        let progress = Arc::new(Progress {
            queued: AtomicU64::default(),
            activity: AtomicU64::default(),
            written: AtomicU64::default(),
            budget,
            held: AtomicU64::default(),
            drained: Notify::new(),
        });
        let written = Arc::clone(&progress);
        let (alive, ended) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            // Dropped with the task, whether it finishes or is aborted: that is what `ended` sees.
            let _alive = alive;
            let _release = Release(Arc::clone(&written));
            while let Some(frame) = frames.recv().await {
                // Each write takes what the stream accepts, so that a slow reader's progress
                // shows within a large frame.
                let mut rest = frame.as_slice();
                while !rest.is_empty() {
                    let Ok(n @ 1..) = half.write(rest).await else {
                        written.written.store(u64::MAX, Ordering::Release);
                        written.drained.notify_one();
                        return;
                    };
                    rest = rest.get(n..).unwrap_or_default();
                    written.written.fetch_add(n as u64, Ordering::AcqRel);
                    written.discharge(n as u64);
                    written.drained.notify_one();
                }
                // The TLS stream keeps what a full socket did not take until its next write or a
                // flush: without the flush, the end of the last frame waits for the next one. A
                // flush that fails is a write that failed.
                if half.flush().await.is_err() {
                    written.written.store(u64::MAX, Ordering::Release);
                    written.drained.notify_one();
                    return;
                }
            }
            let _ = half.shutdown().await;
        });
        FrameWriter {
            queue,
            progress,
            task: Some(task.abort_handle()),
            ended: Some(ended),
            checked: (AtomicU64::new(0), AtomicU64::new(0)),
        }
    }

    /// Send `bytes` as one binary frame. A frame that is `activity` (every message but the
    /// server's ping) marks the socket active once it is written, as the reference's `_flush`
    /// does ([`FrameWriter::check`]).
    pub fn binary(&self, bytes: &[u8], activity: bool) {
        let end = self.send(2, bytes);
        if activity {
            self.progress.activity.store(end, Ordering::Release);
        }
    }

    /// The heartbeat's check of the writes since the check before. They show the socket active
    /// when bytes were written since then and either some are still queued (the reference's
    /// `_sending`, of a peer that reads) or a frame that counts as activity was written to its
    /// end since then (its `_flush` marking the socket). A queue that did not move shows nothing:
    /// a peer that stops reading is not kept by what waits for it, and when bytes that waited at
    /// the check before have moved by less than [`MIN_DRAIN`] (or all of them, if fewer), the
    /// writes are stalled.
    pub fn check(&self) -> Writes {
        let (written, queued) = (self.written(), self.queued());
        let before = self.checked.0.swap(written, Ordering::AcqRel);
        let waiting = self.checked.1.swap(queued, Ordering::AcqRel);
        let activity = self.progress.activity.load(Ordering::Acquire);
        let active = written > before && (written < queued || activity > before);
        // Bytes that waited at the check before must have moved by at least `MIN_DRAIN` (or all
        // of them, if fewer): a peer that takes a trickle holds its replies as long as it likes.
        let waited = waiting.saturating_sub(before);
        if written != u64::MAX
            && waited > 0
            && written.saturating_sub(before) < waited.min(MIN_DRAIN)
        {
            Writes::Stalled
        } else if written != u64::MAX && active {
            Writes::Active
        } else {
            Writes::Idle
        }
    }

    /// The writing task, while it was not aborted: a newer socket from the address aborts it
    /// when it still runs after the session.
    pub fn writes(&self) -> Option<AbortHandle> {
        self.task.clone()
    }

    /// The bytes queued and not yet written.
    pub fn backlog(&self) -> u64 {
        self.queued().saturating_sub(self.written())
    }

    /// Wait until the socket may be read for a new request: while the node's unwritten bytes
    /// are past half its budget, a socket with more than [`LOW_BACKLOG`] unwritten reads
    /// nothing, and its peer waits for the answers it already asked for.
    pub async fn room_for_requests(&self) {
        while self.written() != u64::MAX
            && self.progress.budget.pressed()
            && self.backlog() > LOW_BACKLOG
        {
            self.progress.drained.notified().await;
        }
    }

    /// Whether the node's unwritten bytes are past its budget while this socket holds more than
    /// [`LOW_BACKLOG`] of them: the socket is the one to drop.
    pub fn over_the_budget(&self) -> bool {
        self.progress.budget.exceeded() && self.backlog() > LOW_BACKLOG
    }

    fn queued(&self) -> u64 {
        self.progress.queued.load(Ordering::Acquire)
    }

    fn written(&self) -> u64 {
        self.progress.written.load(Ordering::Acquire)
    }

    /// Send a close frame, with `code` unless it is 1005, and end the writes.
    pub fn close(self, code: u16) {
        let payload = if code == 1005 {
            Vec::new()
        } else {
            code.to_be_bytes().to_vec()
        };
        self.send(8, &payload);
    }

    /// Drop the connection at once, with whatever is still queued.
    pub fn terminate(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    /// Queue a frame; where it ends.
    fn send(&self, opcode: u8, payload: &[u8]) -> u64 {
        let mut frame = vec![0x80 | opcode];
        match (u8::try_from(payload.len()), u16::try_from(payload.len())) {
            (Ok(short @ ..=125), _) => frame.push(short),
            (_, Ok(length)) => {
                frame.push(126);
                frame.extend_from_slice(&length.to_be_bytes());
            }
            _ => {
                frame.push(127);
                frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(payload);
        let length = frame.len() as u64;
        let start = self.progress.queued.fetch_add(length, Ordering::AcqRel);
        self.progress.charge(length);
        let _ = self.queue.send(frame);
        start.saturating_add(length)
    }
}

impl Drop for FrameWriter {
    /// The writes still queued get [`DRAIN_TIMEOUT`], as the library destroys a socket that
    /// closed: a peer that stops reading holds no memory after its session. The timer ends with
    /// the writing task when that ends sooner, so a closed session leaves no task behind for the
    /// whole time.
    fn drop(&mut self) {
        let Some(task) = self.task.take().filter(|task| !task.is_finished()) else {
            return;
        };
        let ended = self.ended.take();
        match (tokio::runtime::Handle::try_current(), ended) {
            (Ok(runtime), Some(ended)) => drop(runtime.spawn(async move {
                // Until the writing task ends or the drain time passes, whichever is first.
                let _ = timeout(DRAIN_TIMEOUT, ended).await;
                task.abort();
            })),
            _ => task.abort(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer over one end of an in-memory pipe whose buffer holds `room` bytes, and the tasks
    /// alive before it was made.
    fn writer(room: usize) -> (FrameWriter, tokio::io::DuplexStream, usize) {
        let metrics = tokio::runtime::Handle::current().metrics();
        let before = metrics.num_alive_tasks();
        let (near, far) = tokio::io::duplex(room);
        let (_read, write) = tokio::io::split(Box::new(near) as Box<dyn Stream>);
        (FrameWriter::spawn(write, Arc::default()), far, before)
    }

    fn alive() -> usize {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    }

    /// A reader over one end of an in-memory pipe, and the other end.
    fn reader() -> (FrameReader, tokio::io::DuplexStream) {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (read, _write) = tokio::io::split(Box::new(near) as Box<dyn Stream>);
        let reader = FrameReader {
            half: read,
            buffer: Vec::new(),
            taken: 0,
            fragmented: None,
            total: 0,
            message: Vec::new(),
            max_message: MAX_MESSAGE,
            drains: 0,
        };
        (reader, far)
    }

    /// A masked binary message of `size` bytes as one frame.
    fn masked(size: usize) -> Vec<u8> {
        let mut frame = vec![0x82, 0x80 | 127];
        frame.extend_from_slice(&(size as u64).to_be_bytes());
        frame.extend_from_slice(&[1, 2, 3, 4]);
        frame.extend(std::iter::repeat_n(7_u8, size));
        frame
    }

    #[tokio::test]
    async fn a_large_message_leaves_no_large_buffer_behind_on_the_server() {
        let (mut reader, mut far) = reader();
        let writing = tokio::spawn(async move {
            far.write_all(&masked(8 * 1024 * 1024)).await.expect("big");
            far.write_all(&masked(10)).await.expect("small");
            far
        });
        assert!(matches!(reader.next().await, Frame::Binary(m) if m.len() == 8 * 1024 * 1024));
        assert!(matches!(reader.next().await, Frame::Binary(m) if m.len() == 10));
        assert!(
            reader.buffer.capacity() <= 64 * 1024,
            "the buffer holds {} bytes after the messages",
            reader.buffer.capacity()
        );
        drop(writing.await.expect("the writer"));
    }

    #[tokio::test]
    async fn a_run_of_empty_fragments_is_parsed_with_few_compactions_of_the_buffer() {
        let (mut reader, _far) = reader();
        // A valid first fragment, 10,000 valid empty continuation frames and a valid final one,
        // all in the buffer at once, as one read of a connection can bring a part of them.
        let mut bytes = vec![0x02, 0x80 | 3, 1, 2, 3, 4, 7 ^ 1, 7 ^ 2, 7 ^ 3];
        for _ in 0..10_000 {
            bytes.extend_from_slice(&[0x00, 0x80, 1, 2, 3, 4]);
        }
        bytes.extend_from_slice(&[0x80, 0x80 | 1, 1, 2, 3, 4, 9 ^ 1]);
        reader.buffer = bytes;
        assert!(matches!(reader.next().await, Frame::Binary(m) if m == [7, 7, 7, 9]));
        assert!(
            reader.drains <= 32,
            "the front of the buffer was drained {} times",
            reader.drains
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_timer_of_a_dropped_writer_ends_with_the_writing_task() {
        let (writer, mut far, before) = writer(1024);
        writer.binary(b"hello", true);
        let mut got = [0u8; 7];
        far.read_exact(&mut got).await.expect("the frame");
        assert_eq!(alive(), before + 1, "the writing task");
        drop(writer);
        // The queue closes, the writing task shuts its half down and ends, and the timer with it:
        // a second on the paused clock is far short of the drain time.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(alive(), before, "no timer left for the drain time");
    }

    #[tokio::test(start_paused = true)]
    async fn a_writer_that_cannot_finish_is_still_aborted_when_the_drain_time_passes() {
        // A pipe of 8 bytes that nobody reads: the writing task blocks on its first frame.
        let (writer, far, before) = writer(8);
        writer.binary(&[7; 64], true);
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(writer);
        tokio::time::sleep(DRAIN_TIMEOUT - Duration::from_secs(1)).await;
        assert_eq!(
            alive(),
            before + 2,
            "the blocked writer and its timer, just before"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(alive(), before, "both gone at the drain time");
        drop(far);
    }

    #[test]
    fn a_date_is_written_as_the_http_server_writes_it() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            http_date(1_790_630_868_000),
            "Mon, 28 Sep 2026 21:27:48 GMT"
        );
        assert_eq!(
            http_date(1_835_395_200_000),
            "Tue, 29 Feb 2028 00:00:00 GMT"
        );
    }
}
