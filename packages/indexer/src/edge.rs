//! The connection edge of the indexer's HTTP server: a cap on open connections (and on the
//! connections of one client, through [`Clients`]), a time after which a connection that does
//! nothing is closed, a time a request may take to arrive, and a longest life for a connection.
//!
//! [`Edge`] wraps the bound listener. It takes a place before it accepts, so at the cap nothing is
//! accepted and the queue of the socket fills (a client then waits or is refused by the system);
//! the place is held by the connection until it is dropped. A [`Limited`] connection has:
//!
//! - the idle rule: a timer that restarts whenever a read or a write completes and ends the
//!   connection with a time-out error when it runs out, so a client that connects and sends
//!   nothing, or stops halfway through a request, does not keep a place;
//! - the request rule: the first byte read after the connection was new or an answer was written
//!   starts the request clock, and a read that delivers data after [`REQUEST_TIMEOUT`] has passed
//!   since then fails; the first write of the answer stops it. A client that drips a request one
//!   byte at a time inside the idle time is cut at the next byte after the request time;
//! - the answer rule: from [`ANSWER_GRACE`] after the first write of an answer on, the client must
//!   have taken [`ANSWER_PACE`] bytes for each second since then, or the next write fails. Every
//!   write that moves a few bytes starts the idle time again, so without this rule a client that
//!   reads a little now and then keeps a large answer in the memory of the server;
//! - the life rule: a connection older than [`MAX_CONNECTION_AGE`] is closed when it is idle
//!   between two requests, so a client that asks one cheap question per idle time does not hold
//!   its place for ever (it opens a new connection, which waits in the system's queue).
//!
//! A request that was read in full and is being served is not idle: the handler holds a [`Busy`]
//! mark of its connection while it works, and an event stream holds one for as long as it is open.
//! Neither the idle timer nor the life rule runs meanwhile, and the idle time starts again when the
//! mark is released. The stream writes a keepalive comment well inside the idle time. A write that
//! makes no progress for the idle time fails all the same, so a client that reads nothing does not
//! keep an open stream's place once the buffers are full. The answer rule does not judge a stream.
//!
//! This is the same guarded connection as the relay's, written again here because the indexer's
//! dependencies do not include the API crate.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::serve::Listener;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

use crate::clients::{Clients, Kind, Slot};

/// How long a request may take to arrive, from its first byte to the first byte of the answer.
/// A fixed bound, not an option.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// How long an answer may be on its way before its pace is judged. A fixed bound, not an option.
pub const ANSWER_GRACE: Duration = Duration::from_secs(60);

/// The bytes a second, from the start of an answer on, that a client must take once
/// [`ANSWER_GRACE`] is over: 4 KiB, half of what a line of 64 kbit/s carries. A fixed bound, not
/// an option.
pub const ANSWER_PACE: u32 = 4_096;

/// How long a connection may live before it is closed when it is idle between two requests. A
/// fixed bound, not an option.
pub const MAX_CONNECTION_AGE: Duration = Duration::from_secs(600);

/// A listener with a cap on the open connections, and an idle time, a request time and a longest
/// life for each.
#[derive(Debug)]
pub struct Edge {
    listener: TcpListener,
    places: Arc<Semaphore>,
    idle: Duration,
    request: Duration,
    max_age: Duration,
    answer: (Duration, u32),
    clients: Option<Arc<Clients>>,
}

impl Edge {
    /// `listener` with at most `max_connections` open at once (at least one) and a connection
    /// closed after `idle` without a byte moving.
    pub fn new(listener: TcpListener, max_connections: usize, idle: Duration) -> Edge {
        Edge {
            listener,
            places: Arc::new(Semaphore::new(
                max_connections.clamp(1, Semaphore::MAX_PERMITS),
            )),
            idle,
            request: REQUEST_TIMEOUT,
            max_age: MAX_CONNECTION_AGE,
            answer: (ANSWER_GRACE, ANSWER_PACE),
            clients: None,
        }
    }

    /// The same, and a connection of a client that holds its share of connections is closed at
    /// once (the cap of all connections is kept).
    pub fn with_clients(
        listener: TcpListener,
        max_connections: usize,
        idle: Duration,
        clients: Arc<Clients>,
    ) -> Edge {
        Edge {
            clients: Some(clients),
            ..Edge::new(listener, max_connections, idle)
        }
    }

    /// The same edge with another request time and another longest life for a connection (the
    /// defaults are [`REQUEST_TIMEOUT`] and [`MAX_CONNECTION_AGE`]).
    #[must_use]
    pub fn with_times(mut self, request: Duration, max_age: Duration) -> Edge {
        self.request = request;
        self.max_age = max_age;
        self
    }

    /// The same edge with another grace and another pace, in bytes a second, for the answers (the
    /// defaults are [`ANSWER_GRACE`] and [`ANSWER_PACE`]).
    #[must_use]
    pub fn with_pace(mut self, grace: Duration, pace: u32) -> Edge {
        self.answer = (grace, pace);
        self
    }
}

impl Listener for Edge {
    type Io = Limited;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Limited, SocketAddr) {
        // The place comes first: at the cap the next client is not accepted until one goes.
        let place = match Arc::clone(&self.places).acquire_owned().await {
            Ok(place) => place,
            // The semaphore is never closed; this arm does not end.
            Err(_) => std::future::pending().await,
        };
        loop {
            let (stream, address) = Listener::accept(&mut self.listener).await;
            let client = match &self.clients {
                Some(clients) => match clients.take(address.ip(), Kind::Connection) {
                    Ok(slot) => slot,
                    // The client holds its share: this connection is closed at once, and the
                    // place goes to the next one.
                    Err(_) => continue,
                },
                None => None,
            };
            let times = Times {
                idle: self.idle,
                request: self.request,
                max_age: self.max_age,
                answer: self.answer,
            };
            return (Limited::new(stream, times, place, client), address);
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// The requests a connection is serving at the moment (and the event streams it has open); while
/// there are any, the connection is not idle.
#[derive(Debug, Clone, Default)]
pub struct Busy(Arc<Served>);

/// The requests being served now, and how many have been in all.
#[derive(Debug, Default)]
struct Served {
    active: AtomicUsize,
    entered: AtomicUsize,
}

impl Busy {
    /// Mark one more request as being served until the returned mark is dropped.
    pub fn enter(&self) -> BusyMark {
        self.0.active.fetch_add(1, Ordering::SeqCst);
        self.0.entered.fetch_add(1, Ordering::SeqCst);
        BusyMark(Arc::clone(&self.0))
    }

    fn active(&self) -> bool {
        self.0.active.load(Ordering::SeqCst) > 0
    }
}

/// A request being served; released on drop.
#[derive(Debug)]
pub struct BusyMark(Arc<Served>);

impl Drop for BusyMark {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy)]
struct Times {
    idle: Duration,
    request: Duration,
    max_age: Duration,
    answer: (Duration, u32),
}

/// A connection that holds its place and ends after an idle time, a request that takes too long
/// to arrive, an answer that is taken too slowly, or a life that is over.
#[derive(Debug)]
pub struct Limited {
    stream: TcpStream,
    idle: Duration,
    request: Duration,
    /// When the request being read started; none between an answer and the next request.
    request_started: Option<Instant>,
    /// When the answer being written started and the bytes of it written; none for a stream.
    answer_started: Option<(Instant, u64)>,
    /// The requests served when it started: another number is another answer.
    answer_of: usize,
    answer: (Duration, u32),
    timer: Pin<Box<Sleep>>,
    /// The requests being served, and whether the last poll saw any.
    busy: Busy,
    was_busy: bool,
    /// Since when a write of a busy connection has been waiting for the client.
    write_since: Option<Instant>,
    /// When the connection was accepted and when it last made progress, and how long it may live.
    opened: Instant,
    last_progress: Instant,
    max_age: Duration,
    _place: OwnedSemaphorePermit,
    _client: Option<Slot>,
}

impl Limited {
    fn new(
        stream: TcpStream,
        times: Times,
        place: OwnedSemaphorePermit,
        client: Option<Slot>,
    ) -> Limited {
        let now = Instant::now();
        let first = times.idle.min(times.max_age);
        let due = now.checked_add(first).unwrap_or(now);
        Limited {
            stream,
            idle: times.idle,
            request: times.request,
            request_started: None,
            answer_started: None,
            answer_of: 0,
            answer: times.answer,
            timer: Box::pin(tokio::time::sleep_until(due)),
            busy: Busy::default(),
            was_busy: false,
            write_since: None,
            opened: now,
            last_progress: now,
            max_age: times.max_age,
            _place: place,
            _client: client,
        }
    }

    /// The mark of the requests this connection serves.
    pub fn busy(&self) -> Busy {
        self.busy.clone()
    }

    /// Bytes were read: the request clock starts with the first of a request and fails the read
    /// that comes after the request time.
    fn read_done(&mut self, filled: bool) -> io::Result<()> {
        if !filled {
            return Ok(());
        }
        let started = *self.request_started.get_or_insert_with(Instant::now);
        if started.elapsed() >= self.request {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the request took too long to arrive",
            ));
        }
        Ok(())
    }

    /// A write of an answer moved `written` bytes (`fresh` for the first after a read): it fails
    /// when the grace is over and the client took less than the pace since the answer started.
    fn answer_moves(&mut self, written: usize, fresh: bool) -> io::Result<()> {
        let now = Instant::now();
        let of = self.busy.0.entered.load(Ordering::SeqCst);
        let same = std::mem::replace(&mut self.answer_of, of) == of && !fresh;
        let before = self.answer_started.filter(|_| same).unwrap_or((now, 0));
        let written = u64::try_from(written).unwrap_or(u64::MAX);
        let (started, taken) = (before.0, before.1.saturating_add(written));
        self.answer_started = Some((started, taken));
        let (grace, pace) = self.answer;
        let spent = now.saturating_duration_since(started);
        let owed = spent.as_millis().saturating_mul(u128::from(pace)) / 1_000;
        if spent >= grace && u128::from(taken) < owed {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client takes the answer too slowly",
            ));
        }
        Ok(())
    }

    /// Progress was made: the idle time starts again (and the timer wakes at the end of the
    /// connection's life if that comes first).
    fn progressed(&mut self) {
        let now = Instant::now();
        self.last_progress = now;
        let idle_end = now.checked_add(self.idle).unwrap_or(now);
        let age_end = self.opened.checked_add(self.max_age).unwrap_or(now);
        self.timer.as_mut().reset(idle_end.min(age_end));
    }

    /// Whether the timer that fired means the connection must go: the idle time has passed, or
    /// the connection is past its life and no request is half read. Otherwise the timer is set
    /// to the next time that can matter.
    fn expired(&mut self) -> bool {
        let now = Instant::now();
        let idle_over = now >= self.last_progress.checked_add(self.idle).unwrap_or(now);
        let old = now >= self.opened.checked_add(self.max_age).unwrap_or(now);
        if idle_over || (old && self.request_started.is_none()) {
            return true;
        }
        let next = self.last_progress.checked_add(self.idle).unwrap_or(now);
        self.timer.as_mut().reset(next);
        false
    }

    /// A write of a busy connection waits for the client: it fails once it has waited the idle time.
    fn write_waits(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let now = Instant::now();
        let since = *self.write_since.get_or_insert(now);
        let due = since.checked_add(self.idle).unwrap_or(now);
        if now >= due {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client read nothing for the idle time",
            )));
        }
        self.was_busy = true;
        self.timer.as_mut().reset(due);
        let _ = self.timer.as_mut().poll(cx);
        Poll::Pending
    }

    /// The result of one poll of the inner stream: a completed one is progress (`restart` false
    /// for a shutdown), a pending one fails once the idle time has passed.
    fn step<T>(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<T>>,
        restart: bool,
    ) -> Poll<io::Result<T>> {
        match polled {
            Poll::Ready(result) => {
                if restart {
                    self.progressed();
                }
                Poll::Ready(result)
            }
            // A request is being served: the connection is not idle, and the idle time starts
            // again once the answer is on its way.
            Poll::Pending if self.busy.active() => {
                self.was_busy = true;
                Poll::Pending
            }
            Poll::Pending if std::mem::take(&mut self.was_busy) => {
                self.progressed();
                let _ = self.timer.as_mut().poll(cx);
                Poll::Pending
            }
            Poll::Pending if self.timer.as_mut().poll(cx).is_ready() => {
                if self.expired() {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the connection made no progress or lived too long",
                    )))
                } else {
                    // Not over: the timer was set again; poll it so it wakes this task.
                    let _ = self.timer.as_mut().poll(cx);
                    Poll::Pending
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for Limited {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        let filled = buf.filled().len() > before;
        match this.step(cx, polled, true) {
            Poll::Ready(Ok(())) => Poll::Ready(this.read_done(filled)),
            other => other,
        }
    }
}

impl AsyncWrite for Limited {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.stream).poll_write(cx, data);
        // The answer has started: the request was read.
        let fresh = this.request_started.take().is_some();
        if this.busy.active() {
            this.answer_started = None;
            if polled.is_pending() {
                return this.write_waits(cx);
            }
        } else {
            let written = match &polled {
                Poll::Ready(Ok(written)) => *written,
                _ => 0,
            };
            this.answer_moves(written, fresh)?;
        }
        this.write_since = None;
        this.step(cx, polled, true)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.stream).poll_flush(cx);
        this.step(cx, polled, true)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.stream).poll_shutdown(cx);
        this.step(cx, polled, false)
    }
}
