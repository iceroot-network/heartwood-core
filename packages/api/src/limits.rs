//! The limits of the relay's own edge: how many connections it holds, how long a connection may
//! make no progress, how long a request may take to arrive, how long the body of a request may take,
//! how many connections one client may hold, and how many requests do their work at once. A public node normally sits behind an edge that does this too (`docs/spec/api.md`
//! section 8); the relay does not rely on it, because a devnet node, a private operator or a
//! misconfigured proxy has none.
//!
//! [`EdgeListener`] wraps a listener: it accepts no connection while the cap is reached, and gives
//! each accepted connection a [`Guarded`] stream that fails a read or a write with `TimedOut`
//! once the connection has made no progress for the idle time (a client that sends half a header
//! and stops, or never reads its answer), or once a request has been arriving for longer than the
//! request time (a client that drips one byte at a time). A connection over the per-client cap is
//! closed at once. The permits of a connection are released when the stream is dropped.
//!
//! The life rule: a connection older than the longest life of a connection ([`EdgeLimits`]) is
//! closed when it is idle between two requests, so that a client that asks one cheap question per
//! idle time does not hold its place for ever.
//!
//! The idle rule: the idle timer starts again on every read or write that completes; a read or
//! write that stays pending for the idle time fails. The request rule: the first byte read after
//! the connection was new or an answer was written starts the request clock, and a read that
//! delivers data after the request time has passed since then fails; the first write stops it.
//!
//! A request that was read in full and is being served is not idle: the handler holds a [`Busy`]
//! mark of its connection while it works, the idle timer does not run meanwhile, and starts again
//! when the mark is released. The time of a request being served is the handler's own (the request
//! time of [`EdgeLimits`]), which answers `unavailable` when it is over.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::serve::Listener;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep, sleep};

use crate::plugins::rate_limit::{ClientKey, client_key};

/// The limits of the edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeLimits {
    /// The most connections held at once; further connections wait in the operating system's
    /// queue until one closes.
    pub max_connections: usize,
    /// The most requests that read the node (or the pool) at once; one more is answered
    /// `unavailable`.
    pub max_in_flight: usize,
    /// How long a connection may make no progress in either direction before it is closed.
    pub idle_timeout: Duration,
    /// How long the body of a request may take once its headers were read.
    pub body_timeout: Duration,
    /// How long a request may take to arrive, from its first byte to the answer's first byte; a
    /// client that drips bytes more slowly is cut when the next byte comes.
    pub request_timeout: Duration,
    /// The most connections one client (an IPv4 address, or an IPv6 /64) may hold at once; one more
    /// is closed at once. A connection from a trusted proxy is not counted.
    pub max_per_client: usize,
    /// How long a connection may live: a kept-alive connection older than this is closed when it is
    /// next idle between two requests, so that a few clients cannot hold the connection cap for
    /// ever by asking one cheap question per idle time. The client opens a new connection, which
    /// waits in the system's queue behind those that were already waiting.
    pub max_connection_age: Duration,
    /// The bytes of request bodies the relay buffers at once, over all connections. A request
    /// reserves a first part before its body is read (the length it declares up to 64 KiB, and
    /// 64 KiB when it declares none), takes more as the body arrives, and gives back what the
    /// body did not use. One client (as the rate limit keys it) may hold at most an eighth of the
    /// budget, or one largest body when that is more. The growth of a body past its first
    /// reservation leaves an eighth of the budget free for the first reservations of other
    /// requests, and a body that sends nothing for a quarter of `body_timeout` is dropped. A
    /// request that does not fit is answered `unavailable`.
    pub body_budget: usize,
}

impl Default for EdgeLimits {
    fn default() -> EdgeLimits {
        EdgeLimits {
            max_connections: 1024,
            max_in_flight: 64,
            idle_timeout: Duration::from_secs(30),
            body_timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(60),
            max_per_client: 16,
            max_connection_age: Duration::from_secs(600),
            body_budget: 64 * 1024 * 1024,
        }
    }
}

/// The address a listener reports, as far as the per-client cap reads it.
pub trait PeerIp {
    /// The IP address of the peer, when it has one.
    fn peer_ip(&self) -> Option<IpAddr>;
}

impl PeerIp for SocketAddr {
    fn peer_ip(&self) -> Option<IpAddr> {
        Some(self.ip())
    }
}

type Held = Arc<Mutex<HashMap<ClientKey, usize>>>;

/// One connection of a client, counted until it is dropped.
struct ClientSlot {
    held: Held,
    key: ClientKey,
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// What the listener knows of a live connection, to pick the one to shed at the cap.
struct Live {
    key: Option<ClientKey>,
    opened: Instant,
    busy: Busy,
    state: Arc<ShedState>,
}

/// The shared state of one connection: whether a request is being read, whether the listener
/// asked for the connection to be closed, and where to wake it.
#[derive(Default)]
struct ShedState {
    reading: AtomicBool,
    shed: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

type Registry = Arc<Mutex<HashMap<u64, Live>>>;

/// An accepted connection, its address and its client's slot (none for a trusted proxy).
type Admitted<L> = (
    <L as Listener>::Io,
    <L as Listener>::Addr,
    Option<ClientSlot>,
);

/// A connection's entry in the registry, removed when the connection is dropped.
struct Entry {
    registry: Registry,
    id: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        let mut registry = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        registry.remove(&self.id);
    }
}

/// A listener that holds at most a number of connections (and a number per client) and times idle
/// and slow ones out.
pub struct EdgeListener<L: Listener> {
    inner: L,
    permits: Arc<Semaphore>,
    held: Held,
    limits: EdgeLimits,
    exempt: Vec<IpAddr>,
    live: Registry,
    next_id: AtomicU64,
    /// A connection that was accepted at the cap and waits for a place, with its client's slot.
    pending: Option<Admitted<L>>,
}

impl<L: Listener> EdgeListener<L>
where
    L::Addr: PeerIp,
{
    /// `inner` under the limits; connections from `exempt` (the trusted proxies) are not counted
    /// per client.
    pub fn new(inner: L, limits: &EdgeLimits, exempt: &[IpAddr]) -> EdgeListener<L> {
        EdgeListener {
            inner,
            permits: Arc::new(Semaphore::new(limits.max_connections)),
            held: Held::default(),
            limits: *limits,
            exempt: exempt
                .iter()
                .map(|address| address.to_canonical())
                .collect(),
            live: Registry::default(),
            next_id: AtomicU64::new(0),
            pending: None,
        }
    }

    /// Ask the oldest idle connection of the client that holds the most places to close, when that
    /// client holds more than the newcomer's own client does: at the cap a client that holds many
    /// places gives one up for one that holds fewer. Returns the state of the connection asked.
    fn shed_for(&self, newcomer: Option<ClientKey>) -> Option<Arc<ShedState>> {
        let live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        let mut counts: HashMap<ClientKey, usize> = HashMap::new();
        for connection in live.values() {
            if let Some(key) = connection.key {
                *counts.entry(key).or_insert(0) += 1;
            }
        }
        let own = newcomer.map_or(0, |key| counts.get(&key).copied().unwrap_or(0));
        let mut holders: Vec<(ClientKey, usize)> = counts.into_iter().collect();
        holders.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        for (key, count) in holders {
            if count <= own {
                break;
            }
            let oldest = live
                .values()
                .filter(|connection| connection.key == Some(key))
                .filter(|connection| {
                    !connection.state.reading.load(Ordering::SeqCst) && !connection.busy.active()
                })
                .min_by_key(|connection| connection.opened);
            if let Some(connection) = oldest {
                connection.state.shed.store(true, Ordering::SeqCst);
                let waker = connection
                    .state
                    .waker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some(waker) = waker {
                    waker.wake();
                }
                return Some(Arc::clone(&connection.state));
            }
        }
        None
    }

    /// A place among the connections. At the cap the listener accepts one connection (one over its
    /// client's share is closed at once) and holds it while it asks for an idle connection of the
    /// biggest holder to close; it accepts no more until that connection has a place. It looks
    /// again every 100 ms, and asks again when none was asked or the asked one stayed busy.
    async fn place(&mut self) -> OwnedSemaphorePermit {
        let mut asked: Option<Arc<ShedState>> = None;
        loop {
            if let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() {
                return permit;
            }
            let permits = Arc::clone(&self.permits);
            if self.pending.is_none() {
                tokio::select! {
                    permit = permits.acquire_owned() => match permit {
                        Ok(permit) => return permit,
                        // The semaphore is never closed; if it were, nothing more is accepted.
                        Err(_) => std::future::pending().await,
                    },
                    (io, address) = self.inner.accept() => self.pending = self.admit(io, address),
                }
                continue;
            }
            if asked
                .as_ref()
                .is_none_or(|state| !state.shed.load(Ordering::SeqCst))
            {
                let key = self.pending.as_ref().and_then(|(_, _, slot)| slot.as_ref());
                asked = self.shed_for(key.map(|slot| slot.key));
            }
            tokio::select! {
                permit = permits.acquire_owned() => match permit {
                    Ok(permit) => return permit,
                    Err(_) => std::future::pending().await,
                },
                () = sleep(Duration::from_millis(100)) => {}
            }
        }
    }

    /// The connection with its client's slot, or `None` when the client holds the most it may:
    /// the connection is then closed at once.
    fn admit(&self, io: L::Io, address: L::Addr) -> Option<Admitted<L>> {
        match address.peer_ip() {
            Some(ip) => self.slot(ip).map(|slot| (io, address, slot)),
            None => Some((io, address, None)),
        }
    }

    /// A slot of the peer's client, or `None` when the client holds the most it may.
    fn slot(&self, ip: IpAddr) -> Option<Option<ClientSlot>> {
        if self.exempt.contains(&ip.to_canonical()) {
            return Some(None);
        }
        let key = client_key(ip);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(key).or_insert(0);
        if *count >= self.limits.max_per_client {
            return None;
        }
        *count += 1;
        Some(Some(ClientSlot {
            held: Arc::clone(&self.held),
            key,
        }))
    }
}

impl<L: Listener> Listener for EdgeListener<L>
where
    L::Addr: PeerIp,
{
    type Io = Guarded<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // The place comes first: at the cap an idle connection of the biggest holder is asked
            // to close for the connection that waits.
            let permit = self.place().await;
            let admitted = match self.pending.take() {
                Some(admitted) => Some(admitted),
                None => {
                    let (io, address) = self.inner.accept().await;
                    self.admit(io, address)
                }
            };
            // The client holds the most it may: this connection is closed at once.
            let Some((io, address, slot)) = admitted else {
                continue;
            };
            let key = slot.as_ref().map(|slot| slot.key);
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let state = Arc::new(ShedState::default());
            let mut guarded = Guarded::new(io, permit, slot, &self.limits);
            guarded.state = Arc::clone(&state);
            guarded.entry = Some(Entry {
                registry: Arc::clone(&self.live),
                id,
            });
            self.live
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    id,
                    Live {
                        key,
                        opened: Instant::now(),
                        busy: guarded.busy(),
                        state,
                    },
                );
            return (guarded, address);
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// The requests a connection is serving at the moment (more than one on a multiplexed
/// connection); while there are any, the connection is not idle.
#[derive(Debug, Clone, Default)]
pub struct Busy(Arc<AtomicUsize>);

impl Busy {
    /// Mark one more request as being served until the returned mark is dropped.
    pub fn enter(&self) -> BusyMark {
        self.0.fetch_add(1, Ordering::SeqCst);
        BusyMark(Arc::clone(&self.0))
    }

    fn active(&self) -> bool {
        self.0.load(Ordering::SeqCst) > 0
    }
}

/// A request being served; released on drop.
#[derive(Debug)]
pub struct BusyMark(Arc<AtomicUsize>);

impl Drop for BusyMark {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A connection that holds a permit and fails when it makes no progress for the idle time.
pub struct Guarded<Io> {
    io: Io,
    idle: Duration,
    request: Duration,
    /// When the request being read started; none between an answer and the next request.
    request_started: Option<Instant>,
    timer: Pin<Box<Sleep>>,
    /// The requests being served, and whether the last poll saw any.
    busy: Busy,
    was_busy: bool,
    /// When the connection was accepted and when it last made progress, and how long it may live.
    opened: Instant,
    last_progress: Instant,
    max_age: Duration,
    /// Whether a request is being read, and the listener's request to close the connection.
    state: Arc<ShedState>,
    entry: Option<Entry>,
    _permit: OwnedSemaphorePermit,
    _slot: Option<ClientSlot>,
}

impl<Io> Guarded<Io> {
    fn new(
        io: Io,
        permit: OwnedSemaphorePermit,
        slot: Option<ClientSlot>,
        limits: &EdgeLimits,
    ) -> Guarded<Io> {
        Guarded {
            io,
            idle: limits.idle_timeout,
            request: limits.request_timeout,
            request_started: None,
            timer: Box::pin(sleep(limits.idle_timeout.min(limits.max_connection_age))),
            busy: Busy::default(),
            was_busy: false,
            opened: Instant::now(),
            last_progress: Instant::now(),
            max_age: limits.max_connection_age,
            state: Arc::new(ShedState::default()),
            entry: None,
            _permit: permit,
            _slot: slot,
        }
    }

    /// Whether the listener asked for this connection to close and it is idle (no request is being
    /// read or served): otherwise the request is left alone. The waker is kept so that the
    /// listener can wake the connection.
    fn shed_asked(&mut self, cx: &Context<'_>) -> bool {
        if self.state.shed.load(Ordering::SeqCst) {
            if !self.state.reading.load(Ordering::SeqCst) && !self.busy.active() {
                return true;
            }
            self.state.shed.store(false, Ordering::SeqCst);
        }
        let mut waker = self
            .state
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match waker.as_ref() {
            Some(held) if held.will_wake(cx.waker()) => {}
            _ => *waker = Some(cx.waker().clone()),
        }
        false
    }

    /// The mark of the requests this connection serves.
    pub fn busy(&self) -> Busy {
        self.busy.clone()
    }

    /// Bytes were read: the request clock starts with the first of a request and fails the read
    /// that comes after the request time.
    fn read_done(&mut self, filled: bool) -> io::Result<()> {
        self.progressed();
        if !filled {
            return Ok(());
        }
        self.state.reading.store(true, Ordering::SeqCst);
        let started = *self.request_started.get_or_insert_with(Instant::now);
        if started.elapsed() >= self.request {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the request took too long to arrive",
            ));
        }
        Ok(())
    }

    /// Progress was made: the idle time starts again (and the timer wakes at the end of the
    /// connection's life if that comes first).
    fn progressed(&mut self) {
        let now = Instant::now();
        self.last_progress = now;
        let idle_end = now + self.idle;
        let age_end = self.opened + self.max_age;
        self.timer.as_mut().reset(idle_end.min(age_end));
    }

    /// Whether the timer that fired means the connection must go: the idle time has passed, or
    /// the connection is past its life and no request is half read. Otherwise the timer is set
    /// to the next time that can matter.
    fn expired(&mut self) -> bool {
        let now = Instant::now();
        let idle_over = now >= self.last_progress + self.idle;
        let old = now >= self.opened + self.max_age;
        if idle_over || (old && self.request_started.is_none()) {
            return true;
        }
        self.timer.as_mut().reset(self.last_progress + self.idle);
        false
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

impl<Io: AsyncRead + Unpin> AsyncRead for Guarded<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.shed_asked(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the connection was closed for a client with fewer places",
            )));
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.io).poll_read(cx, buf);
        let filled = buf.filled().len() > before;
        match this.step(cx, polled, true) {
            Poll::Ready(Ok(())) => Poll::Ready(this.read_done(filled)),
            other => other,
        }
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Guarded<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.io).poll_write(cx, data);
        // The answer has started: the request was read.
        this.request_started = None;
        this.state.reading.store(false, Ordering::SeqCst);
        this.step(cx, polled, true)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.io).poll_flush(cx);
        this.step(cx, polled, true)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.io).poll_shutdown(cx);
        this.step(cx, polled, false)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    /// A listener of in-memory connections; no socket is opened.
    struct Memory {
        queue: Mutex<Vec<(DuplexStream, IpAddr)>>,
    }

    impl Listener for Memory {
        type Io = DuplexStream;
        type Addr = IpAddr;

        async fn accept(&mut self) -> (DuplexStream, IpAddr) {
            loop {
                let next = self.queue.lock().ok().and_then(|mut queue| queue.pop());
                if let Some(next) = next {
                    return next;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        fn local_addr(&self) -> io::Result<IpAddr> {
            Ok(IpAddr::from([0, 0, 0, 0]))
        }
    }

    impl PeerIp for IpAddr {
        fn peer_ip(&self) -> Option<IpAddr> {
            Some(*self)
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    fn limits(connections: usize, idle_ms: u64) -> EdgeLimits {
        EdgeLimits {
            max_connections: connections,
            idle_timeout: Duration::from_millis(idle_ms),
            ..EdgeLimits::default()
        }
    }

    fn memory(count: usize) -> (Memory, Vec<DuplexStream>) {
        memory_from(&vec![1; count])
    }

    /// One connection per entry of `from` (the last byte of the client's address), accepted in
    /// that order.
    fn memory_from(from: &[u8]) -> (Memory, Vec<DuplexStream>) {
        let mut served = Vec::new();
        let mut clients = Vec::new();
        for last in from {
            let (client, server) = duplex(64);
            clients.push(client);
            served.push((server, ip(*last)));
        }
        served.reverse();
        (
            Memory {
                queue: Mutex::new(served),
            },
            clients,
        )
    }

    #[tokio::test]
    async fn a_connection_that_does_nothing_is_closed_after_the_idle_time() {
        let (inner, _clients) = memory(1);
        let mut listener = EdgeListener::new(inner, &limits(4, 50), &[]);
        let (mut io, _) = listener.accept().await;
        let started = Instant::now();
        let mut buffer = [0_u8; 8];
        let result = io.read(&mut buffer).await;
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        assert!(started.elapsed() >= Duration::from_millis(40));
    }

    #[tokio::test]
    async fn a_connection_that_serves_a_request_is_not_idle_and_is_again_after_it() {
        let (inner, _clients) = memory(1);
        let mut listener = EdgeListener::new(inner, &limits(4, 50), &[]);
        let (mut io, _) = listener.accept().await;
        let busy = io.busy();
        let mark = busy.enter();
        let mut buffer = [0_u8; 8];
        // Pending for several idle times: no failure while the request is served.
        let waited = tokio::time::timeout(Duration::from_millis(250), io.read(&mut buffer)).await;
        assert!(
            waited.is_err(),
            "a connection serving a request was cut: {waited:?}"
        );
        // The mark is released: the idle time starts again from now, and then cuts.
        drop(mark);
        let released = Instant::now();
        let result = io.read(&mut buffer).await;
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        assert!(released.elapsed() >= Duration::from_millis(40));
    }

    #[test]
    fn the_defaults_need_many_clients_to_fill_the_connection_cap() {
        let defaults = EdgeLimits::default();
        assert!(defaults.max_connections / defaults.max_per_client >= 64);
        assert_eq!(defaults.max_connection_age, Duration::from_secs(600));
        assert_eq!(defaults.body_budget, 64 * 1024 * 1024);
    }

    #[tokio::test]
    async fn a_connection_past_its_life_is_closed_when_it_is_idle_between_requests() {
        let (inner, mut clients) = memory(1);
        let mut edge = limits(4, 5_000);
        edge.max_connection_age = Duration::from_millis(150);
        let mut listener = EdgeListener::new(inner, &edge, &[]);
        let (mut io, _) = listener.accept().await;
        let mut client = clients.remove(0);
        let started = Instant::now();
        // A client that asks one cheap question per 40 ms: every request is answered, so the
        // connection is never idle for the idle time.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(client.write_all(b"a").await.is_ok());
            let mut buffer = [0_u8; 1];
            assert!(io.read_exact(&mut buffer).await.is_ok());
            assert!(io.write_all(b"b").await.is_ok());
        }
        // Between requests the connection is now past its life: it is closed, long before the
        // idle time of 5 s.
        let mut buffer = [0_u8; 1];
        let result = io.read(&mut buffer).await;
        assert_eq!(
            result.map_err(|error| error.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(140), "{took:?}");
        assert!(took < Duration::from_millis(2_000), "{took:?}");
    }

    #[tokio::test]
    async fn a_connection_that_makes_progress_is_not_timed_out() {
        let (inner, mut clients) = memory(1);
        let mut listener = EdgeListener::new(inner, &limits(4, 200), &[]);
        let (mut io, _) = listener.accept().await;
        let mut client = clients.remove(0);
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(client.write_all(b"ab").await.is_ok());
            let mut buffer = [0_u8; 2];
            assert!(io.read_exact(&mut buffer).await.is_ok());
        }
    }

    #[tokio::test]
    async fn a_client_that_drips_bytes_is_cut_when_the_request_time_has_passed() {
        let (inner, mut clients) = memory(1);
        let mut edge = limits(4, 200);
        edge.request_timeout = Duration::from_millis(120);
        let mut listener = EdgeListener::new(inner, &edge, &[]);
        let (mut io, _) = listener.accept().await;
        let mut client = clients.remove(0);
        let started = Instant::now();
        let mut outcome = Ok(());
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(client.write_all(b"a").await.is_ok());
            let mut buffer = [0_u8; 1];
            outcome = io.read_exact(&mut buffer).await.map(|_| ());
            if outcome.is_err() {
                break;
            }
        }
        assert_eq!(
            outcome.map_err(|error| error.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(120), "{took:?}");
        assert!(took < Duration::from_millis(400), "{took:?}");
    }

    #[tokio::test]
    async fn an_answer_starts_the_next_request_clock_over() {
        let (inner, mut clients) = memory(1);
        let mut edge = limits(4, 500);
        edge.request_timeout = Duration::from_millis(150);
        let mut listener = EdgeListener::new(inner, &edge, &[]);
        let (mut io, _) = listener.accept().await;
        let mut client = clients.remove(0);
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(client.write_all(b"a").await.is_ok());
            let mut buffer = [0_u8; 1];
            assert!(io.read_exact(&mut buffer).await.is_ok());
            assert!(io.write_all(b"b").await.is_ok());
        }
    }

    #[tokio::test]
    async fn the_connection_over_the_client_cap_is_closed_and_other_clients_are_served() {
        let (inner, mut clients) = memory_from(&[7, 7, 7, 8]);
        let mut edge = limits(10, 5_000);
        edge.max_per_client = 2;
        let mut listener = EdgeListener::new(inner, &edge, &[]);
        let (first, _) = listener.accept().await;
        let (second, _) = listener.accept().await;
        // The third connection of client 7 is dropped inside accept; the next one served is 8.
        let (other, address) = listener.accept().await;
        assert_eq!(address, ip(8));
        let mut refused = clients.remove(2);
        let mut buffer = [0_u8; 1];
        assert_eq!(refused.read(&mut buffer).await.ok(), Some(0));
        // A closed connection frees its place.
        drop(first);
        let (more, mut again) = memory_from(&[7]);
        listener.inner = more;
        let (third, _) = listener.accept().await;
        assert!(again.remove(0).write_all(b"a").await.is_ok());
        drop((second, other, third));
    }

    #[tokio::test]
    async fn a_trusted_proxy_is_not_counted_per_client() {
        let (inner, _clients) = memory_from(&[7, 7, 7]);
        let mut edge = limits(10, 5_000);
        edge.max_per_client = 1;
        let mut listener = EdgeListener::new(inner, &edge, &[ip(7)]);
        for _ in 0..3 {
            let accepted = tokio::time::timeout(Duration::from_millis(500), listener.accept());
            assert!(accepted.await.is_ok());
        }
    }

    #[tokio::test]
    async fn at_the_cap_no_connection_is_accepted_until_one_closes() {
        let (inner, _clients) = memory(2);
        let mut listener = EdgeListener::new(inner, &limits(1, 5_000), &[]);
        let (first, _) = listener.accept().await;
        let waiting = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(
            waiting.is_err(),
            "a second connection was accepted at the cap"
        );
        drop(first);
        let second = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        assert!(second.is_ok(), "the cap was not released");
    }

    #[tokio::test]
    async fn at_the_connection_cap_an_idle_connection_of_the_largest_holder_is_shed_for_a_newcomer()
    {
        // Client 7 holds two of the three places, client 8 one; client 9 arrives at the cap.
        let (inner, _clients) = memory_from(&[7, 7, 8, 9]);
        let mut listener = EdgeListener::new(inner, &limits(3, 30_000), &[]);
        let mut readers = Vec::new();
        for _ in 0..3 {
            let (mut io, _) = listener.accept().await;
            readers.push(tokio::spawn(async move {
                let mut buffer = [0_u8; 1];
                io.read(&mut buffer).await
            }));
        }
        let newcomer = tokio::time::timeout(Duration::from_millis(1_000), listener.accept()).await;
        let (_io, address) = newcomer.expect("the newcomer was not given a place");
        assert_eq!(address, ip(9));
        // The oldest idle connection of client 7 was shed; the others were left alone.
        let first = readers.remove(0);
        let shed = tokio::time::timeout(Duration::from_millis(500), first).await;
        let shed = shed.expect("the shed connection was not closed");
        assert!(shed.is_ok_and(|read| read.is_err()));
        assert!(readers.iter().all(|reader| !reader.is_finished()));
    }

    /// A reader of each connection, each ending with the result of its first read.
    fn readers(
        connections: Vec<Guarded<DuplexStream>>,
    ) -> Vec<tokio::task::JoinHandle<io::Result<usize>>> {
        connections
            .into_iter()
            .map(|mut io| {
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 1];
                    io.read(&mut buffer).await
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn at_the_cap_another_idle_connection_is_shed_when_the_asked_one_became_busy() {
        // Client 7 holds two of the three places, client 8 one; client 9 arrives at the cap.
        let (inner, _clients) = memory_from(&[7, 7, 8, 9]);
        let mut listener = EdgeListener::new(inner, &limits(3, 30_000), &[]);
        let (mut asked, _) = listener.accept().await;
        let mut others = Vec::new();
        for _ in 0..2 {
            others.push(listener.accept().await.0);
        }
        let others = readers(others);
        let placed = tokio::time::timeout(Duration::from_millis(1_500), listener.accept());
        // The oldest connection of client 7 is asked to close; a request starts on it before it
        // sees that, so it clears the request and stays.
        let busy = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mark = asked.busy().enter();
            let mut buffer = [0_u8; 1];
            let read = tokio::time::timeout(Duration::from_millis(50), asked.read(&mut buffer));
            (mark, read.await.is_err())
        };
        let (placed, (_mark, stayed)) = tokio::join!(placed, busy);
        let (_io, address) = placed.expect("the newcomer was not given a place");
        assert_eq!(address, ip(9));
        assert!(stayed, "the busy connection was closed");
        // The other idle connection of client 7 was asked instead; client 8's was left alone.
        let mut others = others.into_iter();
        let shed = others.next().expect("a reader");
        let shed = tokio::time::timeout(Duration::from_millis(500), shed).await;
        assert!(shed.is_ok_and(|read| read.is_ok_and(|read| read.is_err())));
        assert!(others.all(|reader| !reader.is_finished()));
    }

    #[tokio::test]
    async fn at_the_cap_a_connection_that_becomes_idle_later_is_shed_for_the_newcomer() {
        let (inner, _clients) = memory_from(&[7, 7, 8, 9]);
        let mut listener = EdgeListener::new(inner, &limits(3, 30_000), &[]);
        let mut connections = Vec::new();
        let mut marks = Vec::new();
        for _ in 0..3 {
            let (io, _) = listener.accept().await;
            marks.push(io.busy().enter());
            connections.push(io);
        }
        let readers = readers(connections);
        // Every connection serves a request when the newcomer arrives; they end 200 ms later.
        let placed = tokio::time::timeout(Duration::from_millis(1_500), listener.accept());
        let done = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(marks);
        };
        let (placed, ()) = tokio::join!(placed, done);
        let (_io, address) = placed.expect("the newcomer was not given a place");
        assert_eq!(address, ip(9));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let closed = readers.iter().filter(|reader| reader.is_finished()).count();
        assert_eq!(closed, 1);
    }

    #[tokio::test]
    async fn at_the_cap_a_newcomer_over_its_client_share_is_closed_and_the_next_is_placed() {
        // Client 7 holds its share of two; its third connection comes before client 9's.
        let (inner, mut clients) = memory_from(&[7, 7, 8, 7, 9]);
        let mut edge = limits(3, 30_000);
        edge.max_per_client = 2;
        let mut listener = EdgeListener::new(inner, &edge, &[]);
        let mut connections = Vec::new();
        for _ in 0..3 {
            connections.push(listener.accept().await.0);
        }
        let _readers = readers(connections);
        let placed = tokio::time::timeout(Duration::from_millis(1_500), listener.accept()).await;
        let (_io, address) = placed.expect("the next client was not given a place");
        assert_eq!(address, ip(9));
        let mut refused = clients.remove(3);
        let mut buffer = [0_u8; 1];
        assert_eq!(refused.read(&mut buffer).await.ok(), Some(0));
    }

    #[tokio::test]
    async fn at_the_cap_a_client_that_holds_as_many_as_the_largest_is_not_given_a_place_by_shedding()
     {
        // The only holder is the newcomer's own client: nothing is shed for it.
        let (inner, _clients) = memory_from(&[7, 7]);
        let mut listener = EdgeListener::new(inner, &limits(1, 30_000), &[]);
        let (first, _) = listener.accept().await;
        let waiting = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(waiting.is_err());
        drop(first);
    }
}
