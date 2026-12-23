//! The connector: one nes session per peer IP, opened only when a request needs it.
//!
//! The IP is the key and the port comes from the peer, so a peer's later port does not open a
//! second session. A new session to an IP less than 10 s after the previous one was created waits
//! for the rest of the 10 s. A session that reports an error is terminated and forgotten; one
//! that closed for good stays until the peer is disconnected, and its requests fail at once. The
//! class of the last error of a request is recorded per IP.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use heartwood_p2p_wire::RouteId;
use indexmap::IndexMap;
use tokio::time::Instant;

use crate::errors::SessionError;
use crate::handshake::HelloSource;
use crate::nes::{ConnectOptions, ErrorHook, Session};
use crate::peer::SharedPeer;
use crate::seams::PeerTransport;
#[cfg(any(test, feature = "difftest"))]
use crate::transport;
use crate::transport::Dial;

/// The pause between the creation of two sessions to one IP.
pub const RECONNECT_PAUSE: Duration = Duration::from_secs(10);

/// The sessions, the last errors and the last creation times, by IP.
#[derive(Clone)]
pub struct Connector {
    options: ConnectOptions,
    dial: Dial,
    callback: Dial,
    /// What the first frame of a session carries and how the reply is judged; none for a
    /// connector without a hello (the tests' mock peers, behind `difftest`).
    hello: Option<HelloSource>,
    shared: Arc<Shared>,
}

#[derive(Debug, Default)]
struct Shared {
    /// Each session with the serial number it was created with.
    sessions: Mutex<IndexMap<IpAddr, (u64, Session)>>,
    errors: Mutex<IndexMap<IpAddr, &'static str>>,
    created: Mutex<IndexMap<IpAddr, Instant>>,
    serial: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connector")
            .field("shared", &self.shared)
            .finish_non_exhaustive()
    }
}

impl Connector {
    /// A connector for a node on `wss://`: its sessions run on streams from `dial` (the TLS dial
    /// of the node's key, [`crate::server::wire::NodeWire`]), whatever pins and ids it applies, and
    /// open with the hello that `hello` makes for each dial. A node has no connector without a hello
    /// and none that dials in the clear.
    pub fn over(dial: Dial, hello: HelloSource) -> Connector {
        Connector::bare(dial).with_hello(hello)
    }

    /// A connector with no session and no hello, connecting over TCP. A test form.
    #[cfg(any(test, feature = "difftest"))]
    #[allow(
        clippy::new_without_default,
        reason = "a connector without a hello is a test form"
    )]
    pub fn new() -> Connector {
        Connector::bare(transport::tcp())
    }

    /// A connector with no hello whose sessions run on streams from `dial` (a test seam: the mock
    /// peer's in-memory connections, which tokio's paused clock can drive).
    #[cfg(any(test, feature = "difftest"))]
    pub fn with_dial(dial: Dial) -> Connector {
        Connector::bare(dial)
    }

    fn bare(dial: Dial) -> Connector {
        let (options, shared) = (ConnectOptions::default(), Arc::default());
        Connector {
            options,
            callback: dial.clone(),
            dial,
            hello: None,
            shared,
        }
    }

    /// Use this dial when a public request needs a new session for its callback.
    /// Current sessions, reconnect limits and the hello are shared with ordinary dials.
    #[must_use]
    pub fn with_callback_dial(mut self, dial: Dial) -> Self {
        self.callback = dial;
        self
    }

    /// The same connector whose sessions open with the hello of the specification:
    /// `source` makes the exchange of each dial ([`crate::handshake::dialer_hellos`]). A dial
    /// for which it makes none, because the node cannot state a hello yet, fails.
    pub fn with_hello(mut self, source: HelloSource) -> Connector {
        self.hello = Some(source);
        self
    }

    /// Send `payload` on `route` to `address` and wait for the response's payload, opening a
    /// session to its IP first when there is none. The reply may be `max_payload` bytes at most
    /// and the session's request timeout becomes `timeout` (a zero keeps the setting).
    pub async fn emit(
        &self,
        address: SocketAddr,
        route: RouteId,
        payload: Vec<u8>,
        timeout: Duration,
        max_payload: usize,
    ) -> Result<Vec<u8>, SessionError> {
        let session = self.connect(address, &self.dial).await?;
        session.request(route, payload, timeout, max_payload).await
    }

    /// The IP's session, created and connected when there is none. A session being created is
    /// returned as it is, so a request made before it has connected fails at once, as the
    /// reference's does.
    async fn connect(&self, address: SocketAddr, dial: &Dial) -> Result<Session, SessionError> {
        let ip = address.ip();
        let cached = lock(&self.shared.sessions).get(&ip).cloned();
        if let Some((serial, session)) = cached {
            if session.current() {
                return Ok(session);
            }
            // Reconnect to exchange the current protocols and the refusal code.
            heartwood_kernel::warning!(
                "Peer {ip} requires an upgrade (incompatible_protocol). Reconnecting with the current protocol"
            );
            self.shared.remove(ip, Some(serial), None);
        }
        let since = lock(&self.shared.created).get(&ip).map(Instant::elapsed);
        if let Some(wait) = since.and_then(|since| RECONNECT_PAUSE.checked_sub(since)) {
            tokio::time::sleep(wait).await;
        }
        let (session, connected) = {
            let mut sessions = lock(&self.shared.sessions);
            if let Some((_, session)) = sessions.get(&ip) {
                return Ok(session.clone());
            }
            let serial = self.shared.serial.fetch_add(1, Ordering::Relaxed);
            let hook = hook(Arc::downgrade(&self.shared), ip, serial);
            let hello = match &self.hello {
                Some(source) => Some(
                    source(address)
                        .ok_or_else(|| SessionError::Ws("No hello to send".to_owned()))?,
                ),
                None => None,
            };
            let (session, connected) =
                Session::connect_hello(address, self.options, hello, hook, dial.clone());
            sessions.insert(ip, (serial, session.clone()));
            lock(&self.shared.created).insert(ip, Instant::now());
            (session, connected)
        };
        connected.await?;
        Ok(session)
    }

    /// Terminate and forget the session to `ip`, and its last error (the reference keeps that on
    /// the peer, which goes with it).
    pub fn disconnect(&self, ip: IpAddr) {
        self.shared.remove(ip, None, None);
        lock(&self.shared.errors).swap_remove(&ip);
    }

    /// The class of the last recorded error of `ip`.
    pub fn last_error(&self, ip: IpAddr) -> Option<&'static str> {
        lock(&self.shared.errors).get(&ip).copied()
    }

    /// Record `name` as the last error of `ip`.
    pub fn set_error(&self, ip: IpAddr, name: &'static str) {
        lock(&self.shared.errors).insert(ip, name);
    }

    /// Forget the last error of `ip`.
    pub fn forget_error(&self, ip: IpAddr) {
        lock(&self.shared.errors).swap_remove(&ip);
    }
}

impl Shared {
    /// Terminate and forget the session to `ip`, only if it is the one numbered `serial` when
    /// given, failing its pending requests with `error` when given; creation times older than the
    /// pause are forgotten for IPs without a session.
    fn remove(&self, ip: IpAddr, serial: Option<u64>, error: Option<SessionError>) {
        let removed = {
            let mut sessions = lock(&self.sessions);
            let current = sessions.get(&ip).map(|(number, _)| *number);
            match current {
                Some(number) if serial.is_none_or(|serial| serial == number) => {
                    sessions.shift_remove(&ip)
                }
                _ => None,
            }
        };
        if let Some((_, session)) = removed {
            match error {
                Some(error) => session.terminate_for(error),
                None => session.terminate(),
            }
        }
        let sessions = lock(&self.sessions);
        lock(&self.created)
            .retain(|ip, at| sessions.contains_key(ip) || at.elapsed() < RECONNECT_PAUSE);
    }
}

/// The error hook of session `serial` to `ip`: the connector terminates and forgets it. After a
/// protocol error the requests pending on it fail with that error, so the communicator can tell a
/// violation from what an honest server causes (a late response, a ping flood); the reference
/// fails them as disconnected, and both are of the class `Error`.
fn hook(shared: Weak<Shared>, ip: IpAddr, serial: u64) -> ErrorHook {
    Arc::new(move |error| {
        if let Some(shared) = shared.upgrade() {
            let protocol = matches!(error, SessionError::Protocol(_)).then_some(error);
            shared.remove(ip, Some(serial), protocol);
        }
    })
}

impl PeerTransport for Connector {
    async fn emit(
        &self,
        peer: &SharedPeer,
        route: RouteId,
        payload: Vec<u8>,
        timeout: Duration,
        max_payload: usize,
    ) -> Result<Vec<u8>, SessionError> {
        let dial = if peer.callback {
            &self.callback
        } else {
            &self.dial
        };
        let session = self.connect(peer.address(), dial).await?;
        session.request(route, payload, timeout, max_payload).await
    }

    fn disconnect(&self, ip: IpAddr) {
        Connector::disconnect(self, ip);
    }

    fn set_error(&self, ip: IpAddr, name: &'static str) {
        Connector::set_error(self, ip, name);
    }

    fn forget_error(&self, ip: IpAddr) {
        Connector::forget_error(self, ip);
    }
}
