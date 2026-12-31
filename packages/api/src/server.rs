//! The server: the API's options, the router and the accept loop.
//!
//! [`router`] builds the axum router of a context: one entry per route of [`crate::routes`], under
//! the base path, and a fallback for every other path. The tests call it in process.
//! [`start`] is the
//! component's form, on the runtime the node's binary hands in.
//!
//! A request goes through these steps, and the first that refuses is the answer: the rate limit
//! (429), the method (405), the content type (415), the body limit (413), the body as one JSON
//! object, the shape of the object (`unknown_field`, `missing_field`), the network, the route.
//!
//! The relay also bounds itself ([`crate::limits`]): a cap on connections, an idle time that
//! closes a connection that makes no progress, a time for the body of a request, and a cap on the
//! requests that read the node at once (one more is answered `unavailable`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::{Body, HttpBody};
use axum::extract::{ConnectInfo, Request};
use axum::http::{Method as HttpMethod, header};
use axum::response::Response;
use axum::routing::any;
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;

use crate::context::ApiContext;
use crate::edge::{
    MAX_BODY_BYTES, error_response, is_json_content_type, over_limit, reply_response,
};
use crate::errors::{ApiCode, ApiError, ServeError};
use crate::limits::{Busy, EdgeLimits, EdgeListener};
use crate::plugins::rate_limit::{ClientKey, RateLimit, client_address, client_key};
use crate::request::Fields;
use crate::routes::{Method, ROUTES, Route, RouteSpec, dispatch, not_supported};

/// The rate limit of the edge (section 8). The defaults are the earlier API's: 300 requests in a
/// window of 60 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Whether the limit is applied.
    pub enabled: bool,
    /// The requests one client may make in a window.
    pub requests: u32,
    /// The window, in seconds.
    pub window_seconds: u32,
}

impl Default for RateLimitConfig {
    fn default() -> RateLimitConfig {
        RateLimitConfig {
            enabled: true,
            requests: 300,
            window_seconds: 60,
        }
    }
}

/// The API's options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiConfig {
    /// Whether the API is served.
    pub enabled: bool,
    /// The address it listens on.
    pub address: SocketAddr,
    /// Whether HTTPS was asked for: the start stops.
    pub https: bool,
    /// The base path (`/api`).
    pub base_path: String,
    /// The edge's rate limit.
    pub rate_limit: RateLimitConfig,
    /// Whether `/network/status` lists the connected peers (off by default).
    pub disclose_peers: bool,
    /// The proxies in front of the relay: a connection from one of them is read as the client
    /// address its `X-Forwarded-For` header reports (`plugins::rate_limit::client_address`).
    /// None by default: every connection is the client.
    pub trusted_proxies: Vec<IpAddr>,
    /// The relay's own bounds on connections, time and requests in flight.
    pub limits: EdgeLimits,
}

impl ApiConfig {
    /// The options of a relay that serves the API on `address` under `/api`.
    pub fn new(address: SocketAddr) -> ApiConfig {
        ApiConfig {
            enabled: true,
            address,
            https: false,
            base_path: "/api".into(),
            rate_limit: RateLimitConfig::default(),
            disclose_peers: false,
            trusted_proxies: Vec::new(),
            limits: EdgeLimits::default(),
        }
    }
}

/// The unit of the body budget, in bytes.
const BODY_UNIT: usize = 1024;

/// What a body reserves before its first byte arrives, at most: the length it declares up to this
/// many bytes, and this many when it declares none. The reservation grows as the body arrives.
const FIRST_RESERVE: usize = 64 * 1024;

/// One client may hold at most this part of the body budget (or one largest body when that is
/// more), so that one address cannot take the whole budget from the others.
const CLIENT_SHARE_DIVISOR: usize = 8;

/// The part of the body budget (an eighth) that only the first reservation of a request may use:
/// a body that grows past its first reservation cannot take the budget below this, so that
/// bodies which stall part-way cannot leave a new request without room to begin.
const GROWTH_KEEP_DIVISOR: usize = 8;

/// A body that sends nothing for this part of the body time is dropped, and its reservation is
/// given back; the body time still bounds the whole body.
const BODY_STALL_DIVISOR: u32 = 4;

/// The units of `bytes` (at least one).
fn units_of(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(BODY_UNIT).max(1)).unwrap_or(u32::MAX)
}

/// The bytes of request bodies the relay buffers at once, over all clients and per client.
struct BodyBudget {
    /// One permit per unit of the budget.
    pool: Semaphore,
    /// The units each client holds now; a client with none has no entry.
    held: Mutex<HashMap<ClientKey, u32>>,
    /// The most units one client may hold.
    share: u32,
    /// The units that stay free for first reservations: the growth of a body does not take them.
    keep: usize,
}

impl BodyBudget {
    fn new(bytes: usize) -> BodyBudget {
        let total = bytes / BODY_UNIT;
        let share = (bytes / CLIENT_SHARE_DIVISOR)
            .max(MAX_BODY_BYTES)
            .min(bytes)
            / BODY_UNIT;
        BodyBudget {
            pool: Semaphore::new(total),
            held: Mutex::new(HashMap::new()),
            share: u32::try_from(share).unwrap_or(u32::MAX),
            keep: total / GROWTH_KEEP_DIVISOR,
        }
    }

    /// `units` more for `key`, or `unavailable` when the client is at its share or the pool is
    /// empty, or, for `growth` of a body already read from, when the pool would fall below the
    /// part kept for first reservations. Nothing waits.
    fn take(&self, key: ClientKey, units: u32, growth: bool) -> Result<(), ApiError> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let have = held.get(&key).copied().unwrap_or(0);
        if have.saturating_add(units) > self.share {
            return Err(ApiError::unavailable());
        }
        // Every take holds the lock, and gives only add permits, so a take that races with this
        // check can only find more room than it saw.
        if growth && self.pool.available_permits() < (units as usize).saturating_add(self.keep) {
            return Err(ApiError::unavailable());
        }
        let permits = self
            .pool
            .try_acquire_many(units)
            .map_err(|_| ApiError::unavailable())?;
        permits.forget();
        held.insert(key, have + units);
        Ok(())
    }

    /// `units` back from `key`.
    fn give(&self, key: ClientKey, units: u32) {
        if units == 0 {
            return;
        }
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(have) = held.get_mut(&key) {
            let back = units.min(*have);
            *have -= back;
            if *have == 0 {
                held.remove(&key);
            }
            self.pool.add_permits(back as usize);
        }
    }

    /// A reservation of `units` for `key`.
    fn reserve(&self, key: ClientKey, units: u32) -> Result<Reservation<'_>, ApiError> {
        self.take(key, units, false)?;
        Ok(Reservation {
            budget: self,
            key,
            units,
        })
    }
}

/// The units of the body budget one request holds; released on drop.
struct Reservation<'a> {
    budget: &'a BodyBudget,
    key: ClientKey,
    units: u32,
}

impl Reservation<'_> {
    /// Hold `units` in all, taking more when that is more than now.
    fn grow_to(&mut self, units: u32) -> Result<(), ApiError> {
        if units > self.units {
            self.budget.take(self.key, units - self.units, true)?;
            self.units = units;
        }
        Ok(())
    }

    /// Hold `units` in all, giving back what is more than that.
    fn shrink_to(&mut self, units: u32) {
        if units < self.units {
            self.budget.give(self.key, self.units - units);
            self.units = units;
        }
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.budget.give(self.key, self.units);
    }
}

/// Why a body was not read.
enum BodyFailure {
    /// The body is over the limit, or its transport failed.
    TooLarge,
    /// The budget has no room for the bytes that arrived.
    Budget(ApiError),
    /// The body sent nothing for the stall time.
    Stalled,
}

/// The body of a request read in full, the reservation growing with the bytes that arrive and
/// shrinking to the real length at the end. A body that sends nothing for `stall` is dropped.
async fn read_body(
    body: Body,
    reservation: &mut Reservation<'_>,
    stall: std::time::Duration,
) -> Result<axum::body::Bytes, BodyFailure> {
    let mut body = std::pin::pin!(body);
    let mut bytes = Vec::new();
    loop {
        let next = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx));
        let Some(frame) = tokio::time::timeout(stall, next)
            .await
            .map_err(|_| BodyFailure::Stalled)?
        else {
            break;
        };
        let frame = frame.map_err(|_| BodyFailure::TooLarge)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if bytes.len().saturating_add(data.len()) > MAX_BODY_BYTES {
            return Err(BodyFailure::TooLarge);
        }
        bytes.extend_from_slice(&data);
        reservation
            .grow_to(units_of(bytes.len()))
            .map_err(BodyFailure::Budget)?;
    }
    reservation.shrink_to(units_of(bytes.len()));
    Ok(axum::body::Bytes::from(bytes))
}

/// Whether a route reads far more than a page of rows: a walk over many accounts, the scan of
/// the locks of an asset or an account, the walk over the stored evidence, or the build of a
/// proof. A client has one of these in flight at a time.
fn is_heavy(route: Route) -> bool {
    matches!(
        route,
        Route::ValidatorVoters
            | Route::FinalityProof
            | Route::FinalityEvidence
            | Route::Asset
            | Route::AssetList
            | Route::AccountAllBalances
            | Route::AccountLocks
    )
}

/// The clients that have a heavy request in flight.
#[derive(Default)]
struct HeavyShare {
    busy: Mutex<HashSet<ClientKey>>,
}

impl HeavyShare {
    /// The place of `key`'s one heavy request, or `unavailable` when it has one in flight already.
    /// Nothing waits.
    fn take(self: &Arc<Self>, key: ClientKey) -> Result<HeavyPlace, ApiError> {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        if !busy.insert(key) {
            return Err(ApiError::unavailable());
        }
        let share = Arc::clone(self);
        Ok(HeavyPlace { share, key })
    }
}

/// The heavy request of a client in flight; released on drop.
struct HeavyPlace {
    share: Arc<HeavyShare>,
    key: ClientKey,
}

impl Drop for HeavyPlace {
    fn drop(&mut self) {
        let mut busy = self
            .share
            .busy
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        busy.remove(&self.key);
    }
}

/// One client may hold this part of the places to do work (at least one place).
const WORK_SHARE_DIVISOR: usize = 8;

/// The places to do work, over all clients and per client.
struct WorkPlaces {
    /// One permit per request that is allowed to do its work at once.
    pool: Semaphore,
    /// The places each client holds now; a client with none has no entry.
    held: Mutex<HashMap<ClientKey, usize>>,
    /// The most places one client may hold.
    share: usize,
}

impl WorkPlaces {
    fn new(places: usize) -> WorkPlaces {
        WorkPlaces {
            pool: Semaphore::new(places),
            held: Mutex::new(HashMap::new()),
            share: (places / WORK_SHARE_DIVISOR).max(1),
        }
    }

    /// A place for `key`, or `unavailable` when the relay is at its cap or the client holds its
    /// share. Nothing waits.
    fn take(self: &Arc<Self>, key: ClientKey) -> Result<WorkPlace, ApiError> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let have = held.get(&key).copied().unwrap_or(0);
        if have >= self.share {
            return Err(ApiError::unavailable());
        }
        let permit = self
            .pool
            .try_acquire()
            .map_err(|_| ApiError::unavailable())?;
        permit.forget();
        held.insert(key, have + 1);
        let places = Arc::clone(self);
        Ok(WorkPlace { places, key })
    }
}

/// A place to do work; released on drop.
struct WorkPlace {
    places: Arc<WorkPlaces>,
    key: ClientKey,
}

impl Drop for WorkPlace {
    fn drop(&mut self) {
        let mut held = self
            .places
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(have) = held.get_mut(&self.key) {
            *have -= 1;
            if *have == 0 {
                held.remove(&self.key);
            }
            self.places.pool.add_permits(1);
        }
    }
}

/// What every handler of the router shares.
struct Shared {
    context: Arc<ApiContext>,
    limiter: RateLimit,
    /// The places to do work, over all clients and per client.
    work: Arc<WorkPlaces>,
    /// The request body the relay may buffer at once, over all clients and per client.
    body: BodyBudget,
    /// The heavy requests in flight, one per client.
    heavy: Arc<HeavyShare>,
}

/// The connection address the server reports for a request (`ConnectInfo<Remote>`), and the mark
/// of the requests the connection is serving ([`Busy`]; one that nothing reads for a request made
/// in process).
#[derive(Debug, Clone)]
pub struct Remote(pub SocketAddr, pub(crate) Busy);

impl
    axum::extract::connect_info::Connected<
        axum::serve::IncomingStream<'_, EdgeListener<tokio::net::TcpListener>>,
    > for Remote
{
    fn connect_info(
        stream: axum::serve::IncomingStream<'_, EdgeListener<tokio::net::TcpListener>>,
    ) -> Remote {
        Remote(*stream.remote_addr(), stream.io().busy())
    }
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
pub fn router(context: Arc<ApiContext>) -> Router {
    let base = base_of(&context.config.base_path);
    let shared = Arc::new(Shared {
        limiter: RateLimit::new(context.config.rate_limit, Arc::clone(&context.clock)),
        work: Arc::new(WorkPlaces::new(context.config.limits.max_in_flight)),
        body: BodyBudget::new(context.config.limits.body_budget),
        heavy: Arc::default(),
        context,
    });
    let mut router = Router::new();
    for spec in ROUTES {
        let shared = Arc::clone(&shared);
        router = router.route(
            &format!("{base}{}", spec.path),
            any(move |request: Request| {
                let shared = Arc::clone(&shared);
                async move { handle(&shared, Some(spec), request).await }
            }),
        );
    }
    let fallback = Arc::clone(&shared);
    router.fallback(move |request: Request| {
        let shared = Arc::clone(&fallback);
        async move { handle(&shared, None, request).await }
    })
}

/// The address a request came from; the unspecified address when the connection is not known
/// (a request made in process).
fn peer_of(request: &Request) -> IpAddr {
    let extensions = request.extensions();
    extensions
        .get::<ConnectInfo<Remote>>()
        .map(|info| info.0.0.ip())
        .or_else(|| {
            extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0.ip())
        })
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// Every `X-Forwarded-For` line of a request, joined in order
/// (`heartwood_kernel::ip::forwarded_list`).
fn forwarded_of(request: &Request) -> Option<String> {
    let headers = request.headers().get_all("x-forwarded-for");
    heartwood_kernel::ip::forwarded_list(headers.iter().map(|value| value.as_bytes()))
}

/// The mark of the connection a request came on; a mark nothing reads when it is not known.
fn busy_of(request: &Request) -> Busy {
    (request.extensions().get::<ConnectInfo<Remote>>())
        .map(|info| info.0.1.clone())
        .unwrap_or_default()
}

async fn handle(shared: &Shared, spec: Option<&'static RouteSpec>, request: Request) -> Response {
    let forwarded = forwarded_of(&request);
    let client = client_address(
        peer_of(&request),
        forwarded.as_deref(),
        &shared.context.config.trusted_proxies,
    );
    if let Err(limited) = shared.limiter.check(client) {
        return error_response(&limited.error());
    }
    let busy = busy_of(&request);
    let answer = match spec {
        Some(spec) => run(shared, spec, request, &busy, client_key(client)).await,
        None => Err(ApiError::new(ApiCode::RouteNotFound)),
    };
    match answer {
        Ok(reply) => reply_response(reply),
        Err(error) => error_response(&error),
    }
}

/// A place to do the work of one request, or `unavailable` when the relay is at its cap or the
/// client holds its share of the places.
fn work_permit(shared: &Shared, client: ClientKey) -> Result<WorkPlace, ApiError> {
    shared.work.take(client)
}

/// The work of a request that was read in full: the connection is not idle while it runs, and
/// the request time of the edge bounds it; a request over that time is answered `unavailable`.
/// The work runs in a task of its own that holds the request's `places` until it ends: a read
/// that has begun runs on when the client breaks the request off or its time passes, and its
/// places are not given back before it ends.
async fn serve<P: Send + 'static>(
    context: &Arc<ApiContext>,
    busy: &Busy,
    spec: &'static RouteSpec,
    fields: Fields,
    client: ClientKey,
    places: P,
) -> Result<crate::response::Reply, ApiError> {
    let (_serving, limit) = (busy.enter(), context.config.limits.request_timeout);
    let context = Arc::clone(context);
    let work = tokio::spawn(async move {
        let _places = places;
        dispatch(&context, spec, &fields, client).await
    });
    match tokio::time::timeout(limit, work).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(error)) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Ok(Err(_)) | Err(_) => Err(ApiError::unavailable()),
    }
}

async fn run(
    shared: &Shared,
    spec: &'static RouteSpec,
    request: Request,
    busy: &Busy,
    client: ClientKey,
) -> Result<crate::response::Reply, ApiError> {
    let context = &shared.context;
    // A route of the asset release is no route at all where no feature of the release is in force.
    if !crate::routes::served_now(context, spec.route) {
        return Err(ApiError::new(ApiCode::RouteNotFound));
    }
    let wanted = match spec.method {
        Method::Post => HttpMethod::POST,
        Method::Get => HttpMethod::GET,
    };
    if request.method() != wanted {
        let allow = if spec.method == Method::Post {
            "POST"
        } else {
            "GET"
        };
        return Err(ApiError::new(ApiCode::MethodNotAllowed).with("allow", allow));
    }
    if let Route::Unsupported(served) = spec.route {
        return Err(not_supported(served));
    }
    if spec.method == Method::Get {
        let permit = work_permit(shared, client)?;
        return serve(context, busy, spec, Fields::empty(), client, permit).await;
    }
    let (parts, body) = request.into_parts();
    let json = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_json_content_type);
    if !json {
        return Err(ApiError::new(ApiCode::UnsupportedMediaType));
    }
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|declared| over_limit(declared, MAX_BODY_BYTES)) {
        return Err(ApiError::new(ApiCode::PayloadTooLarge));
    }
    // A little is reserved before the body is read: the length it declares, up to a first share,
    // or that share when it declares none. The reservation grows as bytes arrive, so a client
    // that declares much and sends nothing holds almost nothing, and one client holds at most
    // its part of the budget. It is held until the answer is made.
    let first = declared.map_or(FIRST_RESERVE, |declared| {
        usize::try_from(declared).map_or(FIRST_RESERVE, |declared| declared.min(FIRST_RESERVE))
    });
    let mut reservation = shared.body.reserve(client, units_of(first))?;
    // The body has a time of its own, and the permit to work is taken after it: a client that
    // stalls its body holds a connection, never a place among the requests that read the node.
    let limit = context.config.limits.body_timeout;
    let read = read_body(
        Body::new(body),
        &mut reservation,
        limit / BODY_STALL_DIVISOR,
    );
    let bytes = match tokio::time::timeout(limit, read).await {
        Ok(Ok(bytes)) => bytes,
        // The only reachable failure of a read that completes is the length limit; a transport
        // failure has no reader left to answer.
        Ok(Err(BodyFailure::TooLarge)) => return Err(ApiError::new(ApiCode::PayloadTooLarge)),
        Ok(Err(BodyFailure::Budget(error))) => return Err(error),
        // The body did not arrive in time, or stopped arriving: it is not a complete JSON object.
        Ok(Err(BodyFailure::Stalled)) | Err(_) => return Err(ApiError::invalid("bad_json", None)),
    };
    let fields = Fields::from_body(&bytes)?;
    // A client's second heavy request is answered `unavailable` at once, before it takes a place
    // among the requests that do work.
    let heavy = is_heavy(spec.route)
        .then(|| shared.heavy.take(client))
        .transpose()?;
    let permit = work_permit(shared, client)?;
    serve(context, busy, spec, fields, client, (heavy, permit)).await
}

/// Serve `context` on a listener that is already bound until `shutdown` completes, then finish
/// the requests in flight.
pub async fn serve_on(
    listener: tokio::net::TcpListener,
    context: Arc<ApiContext>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let listener = EdgeListener::new(
        listener,
        &context.config.limits,
        &context.config.trusted_proxies,
    );
    let service = router(context).into_make_service_with_connect_info::<Remote>();
    axum::serve(listener, service)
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
    /// The address the server is bound to (the configured port 0 is the one the system gave).
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Stop accepting and wait for the requests in flight.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}

/// Bind the configured address and serve `context` on `runtime`. The address is bound before this
/// returns, so a taken address is an error of the start; HTTPS is refused.
pub fn start(
    context: Arc<ApiContext>,
    runtime: &tokio::runtime::Handle,
) -> Result<ServerHandle, ServeError> {
    let address = context.config.address;
    if context.config.https {
        return Err(ServeError::Https);
    }
    let bind = |error: std::io::Error| ServeError::Bind {
        address,
        detail: error.to_string(),
    };
    let listener = std::net::TcpListener::bind(address).map_err(bind)?;
    listener.set_nonblocking(true).map_err(bind)?;
    let local = listener.local_addr().map_err(bind)?;
    let (stop, stopped) = oneshot::channel::<()>();
    let task = runtime.spawn(async move {
        let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
            heartwood_kernel::error!("The API cannot use its listening socket");
            return;
        };
        let shutdown = async move {
            let _ = stopped.await;
        };
        if let Err(error) = serve_on(listener, context, shutdown).await {
            heartwood_kernel::error!("{error}");
        }
    });
    Ok(ServerHandle { stop, task, local })
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request as HttpRequest, StatusCode};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::testkit::{NETWORK, context, context_with};

    fn network() -> Value {
        json!({ "blockchain": "iceroot", "network": NETWORK })
    }

    fn post(path: &str, body: &Value) -> HttpRequest<Body> {
        HttpRequest::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap_or_else(|_| unreachable!())
    }

    async fn answer(
        router: Router,
        request: HttpRequest<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let response = router
            .oneshot(request)
            .await
            .unwrap_or_else(|_| unreachable!());
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, usize::MAX).await.unwrap_or_default();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (parts.status, parts.headers, value)
    }

    fn refusal(body: &Value) -> (&str, &str) {
        (
            body["details"]["refusal"].as_str().unwrap_or(""),
            body["details"]["field"].as_str().unwrap_or(""),
        )
    }

    #[test]
    fn the_route_table_is_consistent() {
        let mut seen = std::collections::HashSet::new();
        for spec in ROUTES {
            assert!(spec.path.starts_with('/'), "{}", spec.path);
            assert!(seen.insert(spec.path), "duplicate {}", spec.path);
            for field in spec.required {
                assert!(
                    spec.allowed.contains(field),
                    "{} requires {field}",
                    spec.path
                );
            }
            assert_eq!(
                spec.network,
                spec.allowed.contains(&"network_identifier"),
                "{}",
                spec.path
            );
        }
        for path in [
            "/block",
            "/validator/list",
            "/account/details",
            "/transaction/submit",
            "/name",
        ] {
            assert!(ROUTES.iter().any(|spec| spec.path == path), "{path}");
        }
    }

    #[test]
    fn the_base_path_is_normalised() {
        assert_eq!(base_of("/api"), "/api");
        assert_eq!(base_of("api/"), "/api");
        assert_eq!(base_of("/"), "");
        assert_eq!(base_of(""), "");
    }

    #[tokio::test]
    async fn an_unknown_path_is_route_not_found() {
        let (status, headers, body) =
            answer(router(context()), post("/api/nothing", &json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["code"], 5001);
        assert_eq!(body["message"], "route_not_found");
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/json; charset=utf-8")
        );
    }

    #[tokio::test]
    async fn a_route_outside_the_base_path_is_not_found() {
        let (status, _, body) = answer(router(context()), post("/other/name", &json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["code"], 5001);
    }

    #[tokio::test]
    async fn another_method_than_post_is_method_not_allowed() {
        let request = HttpRequest::builder()
            .method("GET")
            .uri("/api/name")
            .body(Body::empty())
            .unwrap_or_else(|_| unreachable!());
        let (status, headers, body) = answer(router(context()), request).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(body["code"], 5002);
        assert_eq!(
            headers.get("allow").and_then(|v| v.to_str().ok()),
            Some("POST")
        );
        let (status, headers, _) =
            answer(router(context()), post("/api/api.json", &json!({}))).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            headers.get("allow").and_then(|v| v.to_str().ok()),
            Some("GET")
        );
    }

    #[tokio::test]
    async fn a_request_that_is_not_json_is_unsupported_media_type() {
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/api/name")
            .header("content-type", "text/plain")
            .body(Body::from("{}"))
            .unwrap_or_else(|_| unreachable!());
        let (status, _, body) = answer(router(context()), request).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(body["code"], 1002);
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/api/name")
            .body(Body::from("{}"))
            .unwrap_or_else(|_| unreachable!());
        let (status, _, _) = answer(router(context()), request).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn a_network_that_is_not_the_nodes_is_network_mismatch() {
        let other = json!({ "blockchain": "iceroot", "network": "another-net" });
        let body = json!({ "network_identifier": other, "name": "exampleval" });
        let (status, _, answer) = answer(router(context()), post("/api/name", &body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(answer["code"], 1001);
        assert_eq!(answer["message"], "network_mismatch");
    }

    #[tokio::test]
    async fn a_missing_field_and_an_unknown_field_are_invalid_requests() {
        let missing = json!({ "network_identifier": network() });
        let (status, _, body) = answer(router(context()), post("/api/name", &missing)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], 1000);
        assert_eq!(refusal(&body), ("missing_field", "name"));
        let unknown =
            json!({ "network_identifier": network(), "name": "exampleval", "extra": true });
        let (_, _, body) = answer(router(context()), post("/api/name", &unknown)).await;
        assert_eq!(refusal(&body), ("unknown_field", "extra"));
        let nested =
            json!({ "network_identifier": { "blockchain": "iceroot" }, "name": "exampleval" });
        let (_, _, body) = answer(router(context()), post("/api/name", &nested)).await;
        assert_eq!(
            refusal(&body),
            ("missing_field", "network_identifier.network")
        );
    }

    #[tokio::test]
    async fn a_well_formed_request_reaches_the_controller() {
        let (status, _, body) =
            answer(router(context()), post("/api/network/list", &json!({}))).await;
        assert_ne!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_ne!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, _, body) = answer(
            router(context()),
            post("/api/network/list", &json!({ "metadata": {} })),
        )
        .await;
        assert_ne!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    #[tokio::test]
    async fn the_routes_of_mesh_that_are_not_served_say_so() {
        let (status, _, body) = answer(
            router(context()),
            post("/api/construction/derive", &json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(body["code"], 5003);
        assert!(body.get("details").is_none());
        let (status, _, body) = answer(
            router(context()),
            post("/api/search/transactions", &json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(body["details"]["served_by"], "indexer");
    }

    #[tokio::test]
    async fn the_base_path_of_the_options_is_used() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.base_path = "/v2".into();
        let (status, _, body) = answer(
            router(context_with(config)),
            post("/v2/nothing", &json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["code"], 5001);
    }

    #[tokio::test]
    async fn a_client_over_the_rate_limit_gets_the_cached_body_and_retry_after() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.rate_limit = RateLimitConfig {
            enabled: true,
            requests: 2,
            window_seconds: 60,
        };
        let router = router(context_with(config));
        let from = |address: &str| {
            let mut request = post("/api/nothing", &json!({}));
            let socket: SocketAddr = format!("{address}:5000")
                .parse()
                .unwrap_or_else(|_| unreachable!());
            request.extensions_mut().insert(ConnectInfo(socket));
            request
        };
        for _ in 0..2 {
            let (status, _, _) = answer(router.clone(), from("10.0.0.1")).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        let (status, headers, body) = answer(router.clone(), from("10.0.0.1")).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["code"], 5000);
        assert_eq!(body["retriable"], true);
        assert_eq!(body["details"]["retry_after_seconds"], 60);
        assert_eq!(
            headers.get("retry-after").and_then(|v| v.to_str().ok()),
            Some("60")
        );
        assert!(
            body["description"]
                .as_str()
                .is_some_and(|text| text.contains("on ice"))
        );
        let (status, _, _) = answer(router, from("10.0.0.2")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn every_forwarded_for_line_is_read_not_only_the_first() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.trusted_proxies = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
        config.rate_limit = RateLimitConfig {
            enabled: true,
            requests: 1,
            window_seconds: 60,
        };
        let router = router(context_with(config));
        // The proxy adds its own line after the one the client wrote; both come from the same
        // client address, so the second request is over the limit whatever the client wrote.
        let from = |written: &str| {
            let mut request = post("/api/nothing", &json!({}));
            request.headers_mut().append(
                "x-forwarded-for",
                written.parse().unwrap_or_else(|_| unreachable!()),
            );
            request.headers_mut().append(
                "x-forwarded-for",
                "203.0.113.5".parse().unwrap_or_else(|_| unreachable!()),
            );
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 5000))));
            request
        };
        let (status, _, _) = answer(router.clone(), from("198.51.100.1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = answer(router, from("198.51.100.2")).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn a_forwarded_line_with_a_byte_over_ascii_keeps_the_client_the_proxy_appended() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.trusted_proxies = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
        config.rate_limit = RateLimitConfig {
            enabled: true,
            requests: 1,
            window_seconds: 60,
        };
        let router = router(context_with(config));
        // The client writes a line with a byte over 0x7f in it, and the proxy appends the
        // client's address to that same line: the request is still the client's, not the proxy's.
        let from = |line: &[u8]| {
            let mut request = post("/api/nothing", &json!({}));
            request.headers_mut().append(
                "x-forwarded-for",
                axum::http::HeaderValue::from_bytes(line).unwrap_or_else(|_| unreachable!()),
            );
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 5000))));
            request
        };
        let (status, _, _) = answer(router.clone(), from(b"203.0.113.5")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = answer(router.clone(), from(b"198.51.100.\xff, 203.0.113.5")).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        // A line of odd bytes only names no client: the request counts for the proxy.
        let (status, _, _) = answer(router.clone(), from(b"\xfe\xff")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = answer(router, from(b"\xfe\xff")).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    /// A pool whose every page is read until the test gives `gate` a permit, a read that nothing
    /// stops; `entered` says when one has begun.
    struct HeldRead {
        entered: tokio::sync::mpsc::UnboundedSender<()>,
        gate: Arc<Semaphore>,
    }

    impl crate::views::PoolView for HeldRead {
        fn by_arrival(
            &self,
            _offset: usize,
            _limit: usize,
        ) -> crate::views::BoxFuture<'_, crate::views::Read<(Vec<[u8; 32]>, usize)>> {
            let (entered, gate) = (self.entered.clone(), Arc::clone(&self.gate));
            Box::pin(async move {
                let _ = entered.send(());
                gate.acquire().await.map(|permit| permit.forget()).ok();
                Ok((Vec::new(), 0))
            })
        }
        fn get(
            &self,
            _id: [u8; 32],
        ) -> crate::views::BoxFuture<'_, crate::views::Read<Option<Vec<u8>>>> {
            Box::pin(async { Ok(None) })
        }
        fn highest_nonce(
            &self,
            _sender: heartwood_primitives::Address,
        ) -> crate::views::BoxFuture<'_, crate::views::Read<Option<u64>>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[tokio::test]
    async fn a_request_broken_off_or_out_of_time_keeps_its_place_until_its_read_ends() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        // Eight places: one client holds one at a time.
        config.limits.max_in_flight = 8;
        config.limits.request_timeout = std::time::Duration::from_millis(500);
        let base = Arc::try_unwrap(context_with(config)).unwrap_or_else(|_| unreachable!());
        let (entered, mut reads) = tokio::sync::mpsc::unbounded_channel();
        let gate = Arc::new(Semaphore::new(0));
        let pool = HeldRead {
            entered,
            gate: Arc::clone(&gate),
        };
        let context = Arc::new(ApiContext {
            pool: Arc::new(pool),
            ..base
        });
        let router = router(context);
        let page = || post("/api/mempool", &json!({ "network_identifier": network() }));
        let settle = || tokio::time::sleep(std::time::Duration::from_millis(100));
        // The client breaks its request off while the read runs: the read keeps the place, and
        // the client's next request is refused before it reads anything.
        let first = tokio::spawn(answer(router.clone(), page()));
        within("the first read", reads.recv()).await;
        first.abort();
        let _ = first.await;
        let (status, _, _) = within("the retry", answer(router.clone(), page())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(reads.try_recv().is_err(), "a second read began");
        // The old read ends: the place is the client's again, and it is served.
        gate.add_permits(2);
        settle().await;
        let (status, _, body) = within("the served retry", answer(router.clone(), page())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        within("its read", reads.recv()).await;
        // A request that passes its time is `unavailable`, and its read keeps the place.
        let (status, _, _) = within("one out of time", answer(router.clone(), page())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        within("its read", reads.recv()).await;
        let (status, _, _) = within("the next", answer(router.clone(), page())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            reads.try_recv().is_err(),
            "a read began beside one out of time"
        );
        // Once that read has ended too, the client is served.
        gate.add_permits(2);
        settle().await;
        let (status, _, body) = within("the last", answer(router, page())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// `work`, or a failure of the test named `what` when it has not ended in 5 s.
    async fn within<T>(what: &str, work: impl std::future::Future<Output = T>) -> T {
        let limit = std::time::Duration::from_secs(5);
        (tokio::time::timeout(limit, work).await)
            .unwrap_or_else(|_| panic!("{what}: not within 5 s"))
    }

    #[tokio::test]
    async fn a_body_that_does_not_arrive_in_time_is_refused_and_holds_no_work_permit() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.body_timeout = std::time::Duration::from_millis(50);
        config.limits.max_in_flight = 1;
        let router = router(context_with(config));
        let stalled = HttpRequest::builder()
            .method("POST")
            .uri("/api/network/list")
            .header("content-type", "application/json")
            .body(Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, std::convert::Infallible>,
            >()))
            .unwrap_or_else(|_| unreachable!());
        let (status, _, body) = answer(router.clone(), stalled).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["details"]["refusal"], "bad_json");
        // The one work permit was never taken by the stalled request.
        let (status, _, body) = answer(router, post("/api/network/list", &json!({}))).await;
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }

    #[tokio::test]
    async fn a_request_over_the_in_flight_cap_is_answered_unavailable() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.max_in_flight = 0;
        let (status, _, body) = answer(
            router(context_with(config)),
            post("/api/network/list", &json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["code"], 6001);
        assert_eq!(body["retriable"], true);
    }

    /// The chain of the tests with a block read that takes `delay`.
    struct SlowChain {
        inner: crate::testkit::OneBlockChain,
        delay: std::time::Duration,
    }

    impl crate::views::ChainView for SlowChain {
        fn tip(&self) -> heartwood_state::machine::Tip {
            self.inner.tip()
        }
        fn round(&self) -> heartwood_state::round_state::RoundState {
            self.inner.round()
        }
        fn validators(&self) -> Arc<heartwood_state::validators::ValidatorSet> {
            self.inner.validators()
        }
        fn block_at(
            &self,
            height: u32,
        ) -> crate::views::BoxFuture<
            '_,
            crate::views::Read<Option<Arc<heartwood_database::records::StoredBlock>>>,
        > {
            let delay = self.delay;
            let read = self.inner.block_at(height);
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                read.await
            })
        }
        fn block_by_id(
            &self,
            id: [u8; 32],
        ) -> crate::views::BoxFuture<
            '_,
            crate::views::Read<Option<Arc<heartwood_database::records::StoredBlock>>>,
        > {
            self.inner.block_by_id(id)
        }
    }

    /// Serve a context whose block read takes `delay` on a real socket, ask for block 1 on a
    /// connection that is closed after the answer, and return the whole reply text.
    async fn slow_block_reply(
        delay_ms: u64,
        idle_ms: u64,
        request_ms: u64,
    ) -> (String, std::time::Duration) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.idle_timeout = std::time::Duration::from_millis(idle_ms);
        config.limits.request_timeout = std::time::Duration::from_millis(request_ms);
        let chain = Arc::new(SlowChain {
            inner: crate::testkit::OneBlockChain::new(),
            delay: std::time::Duration::from_millis(delay_ms),
        });
        let context =
            crate::testkit::context_over(config, chain, &crate::testkit::plain_milestones());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap_or_else(|_| unreachable!());
        let local = listener.local_addr().unwrap_or_else(|_| unreachable!());
        let (stop, stopped) = oneshot::channel::<()>();
        let served = tokio::spawn(serve_on(listener, context, async move {
            let _ = stopped.await;
        }));
        let body = json!({
            "network_identifier": { "blockchain": "iceroot", "network": NETWORK },
            "block_identifier": { "index": 1 },
        })
        .to_string();
        let mut socket = tokio::net::TcpStream::connect(local)
            .await
            .unwrap_or_else(|_| unreachable!());
        let request = format!(
            "POST /api/block HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let started = tokio::time::Instant::now();
        let _ = socket.write_all(request.as_bytes()).await;
        let mut reply = Vec::new();
        let _ = socket.read_to_end(&mut reply).await;
        let took = started.elapsed();
        let _ = stop.send(());
        let _ = served.await;
        (String::from_utf8_lossy(&reply).into_owned(), took)
    }

    #[tokio::test]
    async fn a_request_that_takes_longer_than_the_idle_time_is_still_answered() {
        // The block read takes 600 ms; the connection's idle time is 150 ms.
        let (reply, took) = slow_block_reply(600, 150, 10_000).await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(took >= std::time::Duration::from_millis(550), "{took:?}");
    }

    #[tokio::test]
    async fn a_request_over_the_request_time_is_answered_unavailable_and_not_cut() {
        // The block read would take 5 s; the request time is 300 ms; the idle time is shorter.
        let (reply, took) = slow_block_reply(5_000, 100, 300).await;
        assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
        assert!(reply.contains("unavailable"), "{reply}");
        assert!(took < std::time::Duration::from_millis(3_000), "{took:?}");
    }

    #[tokio::test]
    async fn bodies_that_do_not_fit_the_budget_are_answered_unavailable_and_free_it_when_done() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.body_budget = 2 * BODY_UNIT;
        config.limits.body_timeout = std::time::Duration::from_secs(30);
        let router = router(context_with(config));
        // A request that declares 2,048 bytes and then stalls holds the whole budget.
        let stalled = HttpRequest::builder()
            .method("POST")
            .uri("/api/network/list")
            .header("content-type", "application/json")
            .header("content-length", "2048")
            .body(Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, std::convert::Infallible>,
            >()))
            .unwrap_or_else(|_| unreachable!());
        let holder = tokio::spawn(router.clone().oneshot(stalled));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let sized = || {
            let mut request = post("/api/network/list", &json!({}));
            request
                .headers_mut()
                .insert("content-length", axum::http::HeaderValue::from_static("2"));
            request
        };
        let (status, _, body) = answer(router.clone(), sized()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["code"], 6001);
        // Its reservation is released with it: a request of the same kind is read again.
        holder.abort();
        let _ = holder.await;
        let (status, _, body) = answer(router, sized()).await;
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }

    /// A POST to a route that answers whatever it is given, from `address`, whose body is the
    /// chunks in `chunks` and then never ends; `declared` is the length it claims.
    fn stalled_post(
        address: &str,
        declared: Option<usize>,
        chunks: Vec<usize>,
    ) -> HttpRequest<Body> {
        use futures_util::StreamExt;
        let sent = futures_util::stream::iter(chunks.into_iter().map(|size| {
            Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(vec![b' '; size]))
        }));
        let body = Body::from_stream(sent.chain(futures_util::stream::pending()));
        let mut builder = HttpRequest::builder()
            .method("POST")
            .uri("/api/network/list")
            .header("content-type", "application/json");
        if let Some(declared) = declared {
            builder = builder.header("content-length", declared.to_string());
        }
        let mut request = builder.body(body).unwrap_or_else(|_| unreachable!());
        let socket: SocketAddr = format!("{address}:5000")
            .parse()
            .unwrap_or_else(|_| unreachable!());
        request.extensions_mut().insert(ConnectInfo(socket));
        request
    }

    fn small_post_from(address: &str) -> HttpRequest<Body> {
        let mut request = post("/api/network/list", &json!({}));
        let socket: SocketAddr = format!("{address}:5000")
            .parse()
            .unwrap_or_else(|_| unreachable!());
        request.extensions_mut().insert(ConnectInfo(socket));
        request
    }

    #[tokio::test]
    async fn stalled_bodies_from_one_client_leave_the_body_budget_to_another() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.body_timeout = std::time::Duration::from_secs(30);
        let router = router(context_with(config));
        // Sixteen requests of one client, as many as it may hold connections: half declare the
        // largest body, half declare none, and none sends a byte.
        let mut held = Vec::new();
        for index in 0..16 {
            let declared = (index % 2 == 0).then_some(MAX_BODY_BYTES);
            held.push(tokio::spawn(router.clone().oneshot(stalled_post(
                "192.0.2.1",
                declared,
                Vec::new(),
            ))));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let (status, _, body) = answer(router.clone(), small_post_from("192.0.2.2")).await;
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        for task in held {
            task.abort();
        }
    }

    #[tokio::test]
    async fn one_client_cannot_hold_more_than_its_share_of_the_body_budget_with_bodies_that_arrived()
     {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.body_timeout = std::time::Duration::from_secs(30);
        let share = config.limits.body_budget / 8;
        let router = router(context_with(config));
        // Each request delivers one MiB of its declared body and stalls: one client can hold
        // its share of the budget in such bodies, and no more.
        let chunk = 1 << 20;
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(tokio::spawn(router.clone().oneshot(stalled_post(
                "192.0.2.1",
                Some(MAX_BODY_BYTES),
                vec![chunk],
            ))));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let refused = held.iter().filter(|task| task.is_finished()).count();
        assert_eq!(refused, 16 - share / chunk);
        let (status, _, body) = answer(router.clone(), small_post_from("192.0.2.2")).await;
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        for task in held {
            if task.is_finished() {
                let response = task.await.unwrap_or_else(|_| unreachable!());
                let response = response.unwrap_or_else(|_| unreachable!());
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            } else {
                task.abort();
            }
        }
    }

    #[tokio::test]
    async fn eight_clients_with_stalled_bodies_leave_the_body_budget_to_an_honest_post() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.body_timeout = std::time::Duration::from_secs(30);
        let router = router(context_with(config));
        // Eight client keys, each with two bodies that declare the largest size, deliver all but
        // a KiB of it and stall: together they ask for the whole budget.
        let almost = MAX_BODY_BYTES - BODY_UNIT;
        let mut held = Vec::new();
        for key in 1..=8 {
            for _ in 0..2 {
                held.push(tokio::spawn(router.clone().oneshot(stalled_post(
                    &format!("192.0.2.{key}"),
                    Some(MAX_BODY_BYTES),
                    vec![almost],
                ))));
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(1_000)).await;
        // A ninth client is served within a bound, not answered unavailable.
        let served = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            answer(router.clone(), small_post_from("192.0.2.9")),
        )
        .await;
        let (status, _, body) = served.unwrap_or_else(|_| panic!("the honest post was not served"));
        assert_eq!(status, StatusCode::OK, "{body}");
        for task in held {
            task.abort();
        }
    }

    #[tokio::test]
    async fn a_stalled_body_is_dropped_after_the_stall_time_and_gives_its_budget_back() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.limits.body_budget = 2 * BODY_UNIT;
        // The stall time is a quarter of this: 200 ms.
        config.limits.body_timeout = std::time::Duration::from_millis(800);
        let router = router(context_with(config));
        let stalled = HttpRequest::builder()
            .method("POST")
            .uri("/api/network/list")
            .header("content-type", "application/json")
            .header("content-length", "2048")
            .body(Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, std::convert::Infallible>,
            >()))
            .unwrap_or_else(|_| unreachable!());
        let holder = tokio::spawn(router.clone().oneshot(stalled));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let sized = || {
            let mut request = post("/api/network/list", &json!({}));
            request
                .headers_mut()
                .insert("content-length", axum::http::HeaderValue::from_static("2"));
            request
        };
        let (status, _, _) = answer(router.clone(), sized()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        // Past the stall time and well before the body time, the budget is back.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let (status, _, body) = answer(router, sized()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let response = holder
            .await
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn normal_posts_and_a_large_body_inside_the_limits_are_served() {
        let router = router(context());
        let (status, _, body) = answer(router.clone(), post("/api/network/list", &json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // A body of three MiB that arrives in chunks: a JSON object and then spaces.
        let mut chunks = vec![axum::body::Bytes::from_static(b"{}")];
        chunks.extend((0..12).map(|_| axum::body::Bytes::from(vec![b' '; 256 * 1024])));
        let large = HttpRequest::builder()
            .method("POST")
            .uri("/api/network/list")
            .header("content-type", "application/json")
            .body(Body::from_stream(futures_util::stream::iter(
                chunks.into_iter().map(Ok::<_, std::convert::Infallible>),
            )))
            .unwrap_or_else(|_| unreachable!());
        let (status, _, body) = answer(router, large).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A state whose list of assets takes `delay` to read: the work of `/asset/list`.
    struct SlowState {
        inner: crate::testkit::EmptyState,
        delay: std::time::Duration,
    }

    impl crate::views::StateView for SlowState {
        fn account(
            &self,
            address: heartwood_primitives::Address,
        ) -> crate::views::BoxFuture<
            '_,
            crate::views::Read<Option<heartwood_state::accounts::Account>>,
        > {
            self.inner.account(address)
        }
        fn name(
            &self,
            name: heartwood_primitives::Name,
        ) -> crate::views::BoxFuture<
            '_,
            crate::views::Read<Option<heartwood_state::names::NameRecord>>,
        > {
            self.inner.name(name)
        }
        fn assets(
            &self,
        ) -> crate::views::BoxFuture<'_, crate::views::Read<Vec<heartwood_primitives::AssetId>>>
        {
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Ok(Vec::new())
            })
        }
        fn supply(
            &self,
            asset: heartwood_primitives::AssetId,
        ) -> crate::views::BoxFuture<
            '_,
            crate::views::Read<Option<heartwood_state::supply::SupplyCounters>>,
        > {
            self.inner.supply(asset)
        }
        fn voters(
            &self,
            name: heartwood_primitives::Name,
            offset: usize,
            limit: usize,
        ) -> crate::views::BoxFuture<'_, crate::views::Read<crate::views::VoterPage>> {
            self.inner.voters(name, offset, limit)
        }
        fn ranking(
            &self,
        ) -> crate::views::BoxFuture<'_, crate::views::Read<Arc<crate::views::Ranking>>> {
            self.inner.ranking()
        }
        fn attestation(
            &self,
            account: heartwood_primitives::Address,
        ) -> crate::views::BoxFuture<'_, crate::views::Read<Option<heartwood_pool::VersionEntry>>>
        {
            self.inner.attestation(account)
        }
    }

    #[test]
    fn the_walk_over_the_stored_evidence_is_a_heavy_route() {
        // `/finality/evidence` reads every stored evidence row of the chain for each request.
        assert!(is_heavy(Route::FinalityEvidence));
        assert!(is_heavy(Route::FinalityProof));
        assert!(!is_heavy(Route::NetworkStatus));
    }

    #[tokio::test]
    async fn a_client_holds_at_most_one_heavy_request_in_flight() {
        let delay = std::time::Duration::from_millis(600);
        let context = crate::testkit::context_over_state(
            ApiConfig::new(([127, 0, 0, 1], 0).into()),
            Arc::new(crate::testkit::OneBlockChain::new()),
            Arc::new(SlowState {
                inner: crate::testkit::EmptyState,
                delay,
            }),
            &crate::testkit::plain_milestones(),
        );
        let router = router(context);
        let from = |address: &str, path: &str| {
            let body = json!({ "network_identifier": network() });
            let mut request = post(path, &body);
            let socket: SocketAddr = format!("{address}:5000")
                .parse()
                .unwrap_or_else(|_| unreachable!());
            request.extensions_mut().insert(ConnectInfo(socket));
            request
        };
        // The first heavy request of client A is being served.
        let first = tokio::spawn(router.clone().oneshot(from("192.0.2.1", "/api/asset/list")));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        // A second one from A is refused at once, without taking a place or waiting.
        let started = tokio::time::Instant::now();
        let (status, _, body) = answer(router.clone(), from("192.0.2.1", "/api/asset/list")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["code"], 6001);
        assert!(started.elapsed() < delay / 2, "{:?}", started.elapsed());
        // The same client's cheap requests, and another client's heavy one, are served.
        let (status, _, body) =
            answer(router.clone(), from("192.0.2.1", "/api/network/list")).await;
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let other = tokio::spawn(router.clone().oneshot(from("192.0.2.2", "/api/asset/list")));
        let first = first.await.unwrap_or_else(|_| unreachable!());
        let other = other.await.unwrap_or_else(|_| unreachable!());
        assert_eq!(
            first.unwrap_or_else(|_| unreachable!()).status(),
            StatusCode::OK
        );
        assert_eq!(
            other.unwrap_or_else(|_| unreachable!()).status(),
            StatusCode::OK
        );
        // When the first is done the client may ask again.
        let (status, _, body) = answer(router, from("192.0.2.1", "/api/asset/list")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn one_client_cannot_hold_more_than_its_share_of_the_work_places() {
        use tokio::time::Duration;
        let delay = Duration::from_millis(600);
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        // Sixteen places: a client may hold two.
        config.limits.max_in_flight = 16;
        let chain = Arc::new(SlowChain {
            inner: crate::testkit::OneBlockChain::new(),
            delay,
        });
        let context =
            crate::testkit::context_over(config, chain, &crate::testkit::plain_milestones());
        let router = router(context);
        let block = |address: &str| {
            let body = json!({
                "network_identifier": network(),
                "block_identifier": { "index": 1 },
            });
            let mut request = post("/api/block", &body);
            let socket: SocketAddr = format!("{address}:5000")
                .parse()
                .unwrap_or_else(|_| unreachable!());
            request.extensions_mut().insert(ConnectInfo(socket));
            request
        };
        let held: Vec<_> = (0..2)
            .map(|_| tokio::spawn(router.clone().oneshot(block("192.0.2.1"))))
            .collect();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // A third request of the same client is refused at once.
        let started = tokio::time::Instant::now();
        let (status, _, body) = answer(router.clone(), block("192.0.2.1")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(started.elapsed() < delay / 2, "{:?}", started.elapsed());
        // Another client is served while the two are held.
        let other = tokio::spawn(router.clone().oneshot(block("192.0.2.2")));
        for task in held {
            let reply = task.await.unwrap_or_else(|_| unreachable!());
            assert_eq!(
                reply.unwrap_or_else(|_| unreachable!()).status(),
                StatusCode::OK
            );
        }
        let reply = other.await.unwrap_or_else(|_| unreachable!());
        assert_eq!(
            reply.unwrap_or_else(|_| unreachable!()).status(),
            StatusCode::OK
        );
    }

    #[test]
    fn https_is_refused_by_the_start() {
        let mut config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        config.https = true;
        let runtime = tokio::runtime::Builder::new_current_thread().build();
        let runtime = runtime.unwrap_or_else(|_| unreachable!());
        let handle = runtime.handle().clone();
        assert_eq!(
            start(context_with(config), &handle).unwrap_err(),
            ServeError::Https
        );
    }
}
