//! The indexer's HTTP server: the routes of [`crate::routes`] behind an axum router.
//!
//! One handler answers every request: it strips the base path, finds the route and the method,
//! checks the content type and the declared length, reads the body under a time of its own, takes
//! a permit to work (one more request than the permits is answered `unavailable`) and runs the
//! route on a blocking thread, because the routes read the index with SQLite. [`router`] is the
//! router; the tests call it in process. [`serve_on`] runs it on a bound listener until a shutdown
//! future completes, and [`start`] is the form that binds first, so a taken address is an error of
//! the start.
//!
//! `GET /api/events` is the event stream of `indexer.md` section 4: the handler opens a
//! [`Subscription`] on the one read-only connection all the streams share and writes its frames as they are saved,
//! until the client goes, the server stops or the index closes. The streams that may be open at
//! once are capped, and a `POST` to the same path is `method_not_allowed`.
//!
//! The server has the body limit, the content type and the work cap of the relay's edge, and the
//! connection cap, idle time, request time, answer pace and connection life of [`crate::edge`], and
//! the budgets of bodies and of large answers of [`crate::budget`]. It has the per-client share of
//! [`crate::clients`] for connections, event streams and requests in flight (the relay's
//! per-client connection cap, with the same client key), so one address cannot take the places of
//! all the others; heavy reads ([`crate::routes::is_heavy`]: measurements, searches not narrowed by
//! a key, deep pages, the holders of an asset, the key history of an account) have a share of their own, half of the
//! index's read connections and one per client; a heavy read waits a short bounded time for a
//! place ([`ServerConfig::heavy_wait`]). Behind a trusted proxy a request counts against the
//! client the proxy reports, read as the relay's API reads it. It has not the relay's request rate
//! limit: that uses the API crate's connection layer, which the indexer's dependencies do not
//! include, so a public address is fronted by the operator's edge.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use heartwood_kernel::ip::forwarded_list;
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::task::JoinHandle;

use crate::budget::{
    ANSWER_BUDGET, ANSWER_SHARE, BodyBudget, INITIAL_RESERVATION, Reservation, SMALL_ANSWER,
};
use crate::clients::{ClientLimits, Clients, Kind, Slot};
use crate::edge::{Busy, Edge};
use crate::routes::errors::{ApiCode, ApiError};
use crate::routes::history;
use crate::routes::{
    Context, MAX_BODY_BYTES, Reply, RouteSpec, find, is_heavy, is_json_content_type, refuse_early,
    run,
};
use crate::sse::{
    EpochError, KEEPALIVE, Rendering, ResumeError, SharedEvents, Subscription, epoch_request,
    resume_point,
};

/// How long a stop waits for the requests in flight.
pub const STOP_WAIT: Duration = Duration::from_secs(10);

/// The content type of every answer.
pub const JSON_TYPE: &str = "application/json; charset=utf-8";

/// The server's options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// The address it listens on.
    pub address: SocketAddr,
    /// The base path (`/api`).
    pub base_path: String,
    /// The requests that may read the index at once.
    pub max_in_flight: usize,
    /// How long a body may take to arrive.
    pub body_timeout: Duration,
    /// The connections that may be open at once.
    pub max_connections: usize,
    /// How long a connection may move no byte before it is closed. The event stream's keepalive
    /// is sent well inside it.
    pub idle_timeout: Duration,
    /// The event streams that may be open at once (they share one connection of the index).
    pub max_streams: usize,
    /// What one client (an IPv4 address or an IPv6 /64) may hold of the places above, the
    /// proxies that are not counted and the proxies whose `X-Forwarded-For` names the client. The
    /// defaults are 64 connections, 8 event streams and 3 requests in flight (below the index's
    /// four read connections) per client, the loopback addresses as exempt peers and no trusted
    /// proxy.
    pub clients: ClientLimits,
    /// How long a heavy read waits for one of the places for heavy reads before it is answered
    /// `unavailable` ([`HEAVY_WAIT`]). It waits holding its client's share (a request in flight and
    /// the one heavy read), so one client never has more than one heavy read waiting or running.
    pub heavy_wait: Duration,
}

/// The default of [`ServerConfig::heavy_wait`]: short against a client's patience, long against
/// the time a heavy read takes on a quiet server (well under a tenth of a second).
pub const HEAVY_WAIT: Duration = Duration::from_secs(2);

impl ServerConfig {
    /// The options of a server on `address` under `/api`.
    pub fn new(address: SocketAddr) -> ServerConfig {
        ServerConfig {
            address,
            base_path: "/api".into(),
            max_in_flight: 32,
            body_timeout: Duration::from_secs(10),
            max_connections: 1_024,
            idle_timeout: Duration::from_secs(30),
            max_streams: 64,
            clients: ClientLimits::default(),
            heavy_wait: HEAVY_WAIT,
        }
    }
}

/// The server could not be started or stopped on an error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ServeError {
    /// The listening socket could not be opened.
    #[error("the indexer cannot listen on {address}: {detail}")]
    Bind {
        /// The address.
        address: SocketAddr,
        /// Why.
        detail: String,
    },
    /// The server stopped on an error while serving.
    #[error("the indexer's server stopped: {0}")]
    Serving(String),
}

/// The address of the connection a request came in on, as the edge reports it, and the mark of
/// the requests the connection is serving ([`Busy`]; a request that is being served, and an event
/// stream while it is open, keep the connection from being taken for an idle one).
#[derive(Debug, Clone)]
pub struct Peer(pub SocketAddr, pub(crate) Busy);

impl Connected<axum::serve::IncomingStream<'_, Edge>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, Edge>) -> Peer {
        Peer(*stream.remote_addr(), stream.io().busy())
    }
}

/// The busy mark of the connection a request came in on; none for a request made in process.
fn busy_of(request: &Request) -> Option<Busy> {
    (request.extensions().get::<ConnectInfo<Peer>>()).map(|info| info.0.1.clone())
}

/// The client a request counts against, when the connection is known (a request made in process
/// has none unless the caller sets one): the connection's address, or, when the connection comes
/// from a trusted proxy, the address its `X-Forwarded-For` lines report.
fn client_of(clients: &Clients, request: &Request) -> Option<std::net::IpAddr> {
    let extensions = request.extensions();
    let peer = extensions
        .get::<ConnectInfo<Peer>>()
        .map(|info| info.0.0.ip())
        .or_else(|| {
            extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0.ip())
        })?;
    let lines = request.headers().get_all("x-forwarded-for");
    let forwarded = forwarded_list(lines.iter().map(|value| value.as_bytes()));
    Some(clients.client_of(peer, forwarded.as_deref()))
}

struct Shared {
    context: Arc<Context>,
    clients: Arc<Clients>,
    /// The bytes of request bodies buffered at once, and each client's share.
    budget: Arc<BodyBudget>,
    /// The bytes of large answers held for the clients that are taking them.
    answers: Arc<BodyBudget>,
    base: String,
    work: Arc<Semaphore>,
    /// The places for heavy reads ([`is_heavy`]): half of the index's read connections.
    heavy: Arc<Semaphore>,
    heavy_wait: Duration,
    streams: Arc<Semaphore>,
    /// The one connection to the index that every event stream reads through, opened by the first.
    events: tokio::sync::OnceCell<Arc<SharedEvents>>,
    body_timeout: Duration,
    /// Set when the server stops: the open streams end.
    stop: watch::Receiver<bool>,
    /// Keeps `stop` open for a router that nobody stops.
    _keep: Option<watch::Sender<bool>>,
}

/// The base path with a leading slash and no trailing one (`""` for the root).
fn base_of(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

/// The router of `context`.
pub fn router(context: Arc<Context>, config: &ServerConfig) -> Router {
    let (keep, stop) = watch::channel(false);
    let clients = Clients::new(config.clients.clone());
    build(context, config, stop, Some(keep), clients)
}

fn build(
    context: Arc<Context>,
    config: &ServerConfig,
    stop: watch::Receiver<bool>,
    keep: Option<watch::Sender<bool>>,
    clients: Arc<Clients>,
) -> Router {
    let heavy = (context.reader.connections() / 2).max(1);
    let shared = Arc::new(Shared {
        context,
        budget: BodyBudget::standard(Arc::clone(&clients)),
        answers: BodyBudget::of_answers(ANSWER_BUDGET, ANSWER_SHARE, Arc::clone(&clients)),
        clients,
        base: base_of(&config.base_path),
        work: Arc::new(Semaphore::new(config.max_in_flight.max(1))),
        heavy: Arc::new(Semaphore::new(heavy)),
        heavy_wait: config.heavy_wait,
        streams: Arc::new(Semaphore::new(config.max_streams.max(1))),
        events: tokio::sync::OnceCell::new(),
        body_timeout: config.body_timeout,
        stop,
        _keep: keep,
    });
    Router::new().fallback(move |request: Request| {
        let shared = Arc::clone(&shared);
        async move { handle(&shared, request).await }
    })
}

/// The most bytes of a large answer the connection takes at a time.
const PIECE: usize = 64 * 1024;

/// The answer `reply` to the client at `peer`. A large one takes its bytes out of the budget of the
/// answers, or is answered `unavailable`, and is handed to the connection in pieces: the bytes are
/// held once, and given back with the last piece.
fn respond(shared: &Shared, peer: Option<std::net::IpAddr>, reply: Reply) -> Response {
    let mut bytes = serde_json::to_vec(&reply.body).unwrap_or_default();
    if bytes.len() <= SMALL_ANSWER {
        return write(reply.status, bytes.into(), None);
    }
    drop(reply.body);
    bytes.shrink_to_fit();
    let length = bytes.len();
    let Ok(held) = shared.answers.reserve(peer, length) else {
        return refuse(&ApiError::unavailable());
    };
    let whole = (Bytes::from(bytes), Some(held));
    let pieces = futures_util::stream::unfold(whole, |(mut rest, held)| async move {
        let piece = rest.split_to(rest.len().min(PIECE));
        let held = held.filter(|_| !rest.is_empty());
        (!piece.is_empty()).then_some((Ok::<_, std::convert::Infallible>(piece), (rest, held)))
    });
    let mut response = write(reply.status, Body::from_stream(pieces), None);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    response
}

fn response(status: u16, body: &Value, allow: Option<&str>) -> Response {
    write(
        status,
        serde_json::to_vec(body).unwrap_or_default().into(),
        allow,
    )
}

fn write(status: u16, body: Body, allow: Option<&str>) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(JSON_TYPE));
    if let Some(allow) = allow
        && let Ok(value) = HeaderValue::from_str(allow)
    {
        headers.insert(header::ALLOW, value);
    }
    response
}

fn refuse(error: &ApiError) -> Response {
    let allow = error.details.get("allow").and_then(Value::as_str);
    response(error.status(), &error.body(), allow)
}

/// One more of `kind` for the client of `peer`; `unavailable` when it holds its share.
fn take(
    shared: &Shared,
    peer: Option<std::net::IpAddr>,
    kind: Kind,
) -> Result<Option<Slot>, ApiError> {
    match peer {
        Some(ip) => (shared.clients.take(ip, kind)).map_err(|_| ApiError::unavailable()),
        None => Ok(None),
    }
}

async fn handle(shared: &Shared, request: Request) -> Response {
    let peer = client_of(&shared.clients, &request);
    let busy = busy_of(&request);
    if request.method() == axum::http::Method::GET && is_events(shared, request.uri().path()) {
        // Only what the stream needs is taken from the request: it is not held across the awaits.
        let header_id = (request.headers().get("last-event-id"))
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let query = request.uri().query().map(str::to_owned);
        drop(request);
        return match events(shared, peer, busy, header_id, query).await {
            Ok(response) => response,
            Err(error) => refuse(&error),
        };
    }
    match answer(shared, peer, busy, request).await {
        Ok(reply) => respond(shared, peer, reply),
        Err(error) => refuse(&error),
    }
}

/// Whether `path` is the event stream's.
fn is_events(shared: &Shared, path: &str) -> bool {
    path.strip_prefix(&shared.base) == Some("/events")
}

/// The event stream of a client (`indexer.md` section 4). The resume point is read before the
/// stream is opened, so a value that is not a number is `bad_number` and never a stream.
async fn events(
    shared: &Shared,
    peer: Option<std::net::IpAddr>,
    busy: Option<Busy>,
    header_id: Option<String>,
    query: Option<String>,
) -> Result<Response, ApiError> {
    let header_id = header_id.as_deref();
    let parameter = |wanted: &str| {
        query.as_deref().and_then(|query| {
            query
                .split('&')
                .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
                .find(|(name, _)| *name == wanted)
                .map(|(_, value)| value)
        })
    };
    let after = parameter("after");
    let resume = resume_point(header_id, after).map_err(|error| match error {
        ResumeError::NotANumber => {
            let from_header = header_id.is_some_and(|value| !value.trim().is_empty());
            let field = if from_header {
                "Last-Event-ID"
            } else {
                "after"
            };
            ApiError::invalid("bad_number", Some(field))
        }
    })?;
    let epoch = epoch_request(parameter("epoch")).map_err(|error| {
        let refusal = match error {
            EpochError::NotHex => "bad_hex",
            EpochError::Length => "bad_length",
        };
        ApiError::invalid(refusal, Some("epoch"))
    })?;
    let context = &shared.context;
    let Some(wake) = context.wake.clone() else {
        return Err(ApiError::unavailable());
    };
    let client = take(shared, peer, Kind::Stream)?;
    let place = Arc::clone(&shared.streams)
        .try_acquire_owned()
        .map_err(|_| ApiError::unavailable())?;
    let path = context.reader.path().to_path_buf();
    let rendering = Rendering {
        network: context.network.name.clone(),
        epoch_seconds: context.network.epoch_seconds,
        hrp: context.network.hrp,
    };
    let events = shared
        .events
        .get_or_try_init(|| async {
            let opened = tokio::task::spawn_blocking(move || SharedEvents::open(&path)).await;
            match opened {
                Ok(Ok(events)) => Ok(Arc::new(events)),
                Ok(Err(error)) => {
                    heartwood_kernel::error!(
                        "Indexer: the event streams could not open the index: {error}"
                    );
                    Err(ApiError::internal())
                }
                Err(_) => Err(ApiError::internal()),
            }
        })
        .await?;
    let events = Arc::clone(events);
    let opened = tokio::task::spawn_blocking(move || {
        Subscription::start_shared(events, wake, rendering, resume, epoch)
    })
    .await;
    let subscription = match opened {
        Ok(Ok(subscription)) => subscription,
        Ok(Err(crate::IndexError::PrimaryPending)) => return Err(ApiError::unavailable()),
        Ok(Err(error)) => {
            heartwood_kernel::error!("Indexer: the event stream could not start: {error}");
            return Err(ApiError::internal());
        }
        Err(_) => return Err(ApiError::internal()),
    };
    let open = Open {
        subscription,
        stop: shared.stop.clone(),
        _place: place,
        _client: client,
        // The connection is not idle, and not past its life, while the stream is open; a write
        // that waits the idle time for a client that reads nothing still ends it.
        _serving: busy.as_ref().map(Busy::enter),
    };
    let frames = futures_util::stream::unfold(open, |mut open| async move {
        if *open.stop.borrow() {
            return None;
        }
        let next = tokio::select! {
            next = open.subscription.next(KEEPALIVE) => next,
            _ = open.stop.wait_for(|stop| *stop) => return None,
        };
        match next {
            Ok(Some(frames)) => Some((
                Ok::<_, std::convert::Infallible>(Bytes::from(frames.concat())),
                open,
            )),
            // The index closed: the stream ends and the client reconnects.
            Ok(None) => None,
            Err(error) => {
                heartwood_kernel::error!("Indexer: the event stream stopped: {error}");
                None
            }
        }
    });
    let mut response = Response::new(Body::from_stream(frames));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok(response)
}

/// One open event stream: the client's place in it, the stop of the server and the stream's
/// place among the streams that may be open.
struct Open {
    subscription: Subscription,
    stop: watch::Receiver<bool>,
    _place: OwnedSemaphorePermit,
    _client: Option<Slot>,
    _serving: Option<crate::edge::BusyMark>,
}

/// The refusal `code` of a request whose body is not read. A route of the asset release that is
/// not served now answers `route_not_found` instead, which takes a read of the index and so a
/// place among the requests that work: the client's share first, as for any read.
async fn early_refusal(
    shared: &Shared,
    peer: Option<std::net::IpAddr>,
    spec: &RouteSpec,
    code: ApiCode,
) -> ApiError {
    if !history::gated(spec) {
        return ApiError::new(code);
    }
    let Ok(client) = take(shared, peer, Kind::Request) else {
        return ApiError::unavailable();
    };
    let Ok(permit) = Arc::clone(&shared.work).try_acquire_owned() else {
        return ApiError::unavailable();
    };
    let context = Arc::clone(&shared.context);
    let spec = *spec;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _client = client;
        refuse_early(&context, &spec, ApiError::new(code))
    })
    .await
    .unwrap_or_else(|_| ApiError::internal())
}

async fn answer(
    shared: &Shared,
    peer: Option<std::net::IpAddr>,
    busy: Option<Busy>,
    request: Request,
) -> Result<Reply, ApiError> {
    let path = request.uri().path().to_owned();
    let relative = path
        .strip_prefix(&shared.base)
        .filter(|rest| rest.is_empty() || rest.starts_with('/') || shared.base.is_empty())
        .ok_or_else(|| ApiError::new(ApiCode::RouteNotFound))?;
    let spec = find(relative, request.method().as_str())?;
    let (parts, body) = request.into_parts();
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if !content_type.as_deref().is_some_and(is_json_content_type) {
        return Err(early_refusal(shared, peer, spec, ApiCode::UnsupportedMediaType).await);
    }
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|declared| declared > u64::try_from(MAX_BODY_BYTES).unwrap_or(u64::MAX))
    {
        return Err(early_refusal(shared, peer, spec, ApiCode::PayloadTooLarge).await);
    }
    // The body has a time of its own, and the permit to work is taken after it: a client that
    // stalls its body holds a connection and never a place among the requests that read the index.
    // The bytes it buffers come out of a budget with a share for each client, taken as they arrive.
    let mut reservation = shared
        .budget
        .reserve(
            peer,
            usize::try_from(declared.unwrap_or(0))
                .unwrap_or(usize::MAX)
                .clamp(1, INITIAL_RESERVATION),
        )
        .map_err(|_| ApiError::unavailable())?;
    let read = read_body(Body::new(body), &mut reservation);
    let bytes = match tokio::time::timeout(shared.body_timeout, read).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(ApiError::invalid("bad_json", None)),
    };
    reservation.shrink_to(bytes.len());
    // From here the request is being served: the connection is not idle meanwhile.
    let _serving = busy.as_ref().map(Busy::enter);
    // The client's share of the requests in flight, then the server's: the slot goes with the
    // blocking task, which cannot be cancelled, so it is released when the read ends.
    let client = take(shared, peer, Kind::Request)?;
    // A heavy read also needs the client's one heavy read, and one of the places for heavy reads:
    // over the client's share it is answered `unavailable` at once; for a place it waits a short
    // bounded time holding that share, then is answered `unavailable`. It never waits for a
    // connection of the index, so the other connections stay for the requests that cost little.
    let heavy = if is_heavy(spec, &bytes) {
        let client = take(shared, peer, Kind::Heavy)?;
        let place = Arc::clone(&shared.heavy).acquire_owned();
        let place = (tokio::time::timeout(shared.heavy_wait, place).await)
            .ok()
            .and_then(Result::ok)
            .ok_or_else(ApiError::unavailable)?;
        Some((client, place))
    } else {
        None
    };
    let permit = Arc::clone(&shared.work)
        .try_acquire_owned()
        .map_err(|_| ApiError::unavailable())?;
    let context = Arc::clone(&shared.context);
    let joined = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _client = client;
        let _heavy = heavy;
        let _reservation = reservation;
        run(&context, spec, content_type.as_deref(), &bytes)
    })
    .await;
    match joined {
        Ok(Ok(answer)) => Ok(Reply {
            status: 200,
            body: Value::Object(answer),
        }),
        Ok(Err(error)) => Err(error),
        Err(_) => {
            heartwood_kernel::error!("Indexer: a route panicked");
            Err(ApiError::internal())
        }
    }
}

/// The body of a request as bytes, at most [`MAX_BODY_BYTES`], with the bytes it holds reserved as
/// they arrive: `unavailable` when the budget or the client's share has no room for more.
async fn read_body(body: Body, reservation: &mut Reservation) -> Result<Vec<u8>, ApiError> {
    use futures_util::StreamExt;
    let mut stream = body.into_data_stream();
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ApiError::new(ApiCode::PayloadTooLarge))?;
        let size = bytes.len().saturating_add(chunk.len());
        if size > MAX_BODY_BYTES {
            return Err(ApiError::new(ApiCode::PayloadTooLarge));
        }
        reservation
            .grow_to(size)
            .map_err(|_| ApiError::unavailable())?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Serve `context` on a bound `listener` until `shutdown` completes, then finish the requests in
/// flight.
pub async fn serve_on(
    listener: tokio::net::TcpListener,
    context: Arc<Context>,
    config: &ServerConfig,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let (hold, stop) = watch::channel(false);
    let clients = Clients::new(config.clients.clone());
    let router = build(context, config, stop, None, Arc::clone(&clients));
    let edge = Edge::with_clients(
        listener,
        config.max_connections,
        config.idle_timeout,
        clients,
    );
    // The open streams end when the shutdown starts: graceful shutdown waits for every response.
    let shutdown = async move {
        shutdown.await;
        let _ = hold.send(true);
    };
    axum::serve(edge, router.into_make_service_with_connect_info::<Peer>())
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|error| ServeError::Serving(error.to_string()))
}

/// A running server.
#[derive(Debug)]
pub struct ServerHandle {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
    local: SocketAddr,
}

impl ServerHandle {
    /// The address the server is bound to (a configured port 0 is the one the system gave).
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Stop accepting and wait for the requests in flight, for [`STOP_WAIT`] at most: a
    /// connection that does not finish by then is dropped.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        let mut task = self.task;
        if tokio::time::timeout(STOP_WAIT, &mut task).await.is_err() {
            task.abort();
        }
    }
}

/// Bind the configured address and serve `context` on `runtime`. The address is bound before this
/// returns, so a taken address is an error of the start.
pub fn start(
    context: Arc<Context>,
    config: ServerConfig,
    runtime: &tokio::runtime::Handle,
) -> Result<ServerHandle, ServeError> {
    let address = config.address;
    let bind = |error: std::io::Error| ServeError::Bind {
        address,
        detail: error.to_string(),
    };
    let listener = std::net::TcpListener::bind(address).map_err(bind)?;
    listener.set_nonblocking(true).map_err(bind)?;
    let local = listener.local_addr().map_err(bind)?;
    // Made a tokio listener here, so a failure is an error of the start.
    let listener = {
        let _entered = runtime.enter();
        tokio::net::TcpListener::from_std(listener).map_err(bind)?
    };
    let (stop, stopped) = oneshot::channel::<()>();
    let task = runtime.spawn(async move {
        let shutdown = async move {
            let _ = stopped.await;
        };
        if let Err(error) = serve_on(listener, context, &config, shutdown).await {
            heartwood_kernel::error!("{error}");
        }
    });
    Ok(ServerHandle { stop, task, local })
}
