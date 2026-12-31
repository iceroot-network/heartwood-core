//! The indexer's routes (`docs/spec/indexer.md` section 2, over the conventions of
//! `docs/spec/api.md`).
//!
//! Every route is `POST /api<route>` of a JSON object that names the network, and every answer is
//! a JSON object stamped with the block it was read at. [`respond`] is the whole path of a request
//! as plain values: the route, the method, the content type, the body limit, the body as one JSON
//! object, the shape, the network and the controller. The HTTP server ([`crate::server`]) calls it
//! and writes the answer; the tests call it directly.
//!
//! - [`errors`], [`request`], [`text`]: the error model, the request reader and the text forms,
//!   written again for this crate (it has no edge to the API crate).
//! - [`network`], [`blocks`], [`balances`]: the routes the indexer shares with the relay
//!   (`indexer.md` section 1), over its own database and with the differences of that section.
//! - [`render`]: transactions and operations in the view form of `api.md`.
//! - [`search`], [`account`], [`validator`], [`status`]: one function per route.
//! - [`finality`]: the finality history of a network that enforces finality (penalties, rounds).
//! - [`terms`], [`sharing`], [`declarations`], [`snapshot`]: the routes of the measurements
//!   (`sharing` also holds `/validator/funding` and `/validator/reliability`), computed from the
//!   index at the block the answer is stamped with.

use std::sync::Arc;

use heartwood_crypto::{Milestones, Network};
use serde_json::{Map, Value, json};
use tokio::sync::watch;

use crate::reader::{Reader, Snapshot};
use crate::writer::Tip;

pub mod account;
pub mod balances;
pub mod blocks;
pub mod declarations;
pub mod errors;
pub mod facts;
pub mod fees;
pub mod finality;
pub mod history;
pub(crate) mod names;
pub mod network;
pub mod options;
pub mod render;
pub mod request;
pub mod search;
pub mod sharing;
pub mod snapshot;
pub mod status;
pub mod terms;
pub mod text;
pub mod validator;

use errors::{ApiCode, ApiError};
use request::{Fields, check_network};

/// The largest request body, in bytes (`api.md` section 1, "Limits").
pub const MAX_BODY_BYTES: usize = 4_194_304;

/// What the routes read.
pub struct Context {
    /// The network this indexer serves (`network.json`).
    pub network: Arc<Network>,
    /// The milestones, for the values in force at a height.
    pub milestones: Arc<Milestones>,
    /// The software version the indexer reports.
    pub software_version: String,
    /// The optional release tag stamped into this indexer binary.
    pub release: Option<&'static str>,
    /// Read-only connections on the index.
    pub reader: Reader,
    /// The newest event id, changed after the commit that saved it (`Index::subscribe`): what a
    /// waiting event stream wakes on. None where there is no stream.
    pub wake: Option<watch::Receiver<u64>>,
}

impl Context {
    /// Run `read` on a snapshot of the index: `unavailable` when every connection is in use and
    /// `internal_error` (logged) when the file cannot be read.
    pub fn read<T>(
        &self,
        read: impl FnOnce(&Snapshot<'_>) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        match self.reader.read(|snapshot| Ok(read(snapshot))) {
            Ok(Some(answer)) => answer,
            Ok(None) => Err(ApiError::unavailable()),
            Err(error) => Err(error.into()),
        }
    }
}

impl Context {
    /// [`Context::read`] at the indexed tip: `unavailable` when the index holds no block.
    pub fn read_tip<T>(
        &self,
        read: impl FnOnce(&rusqlite::Connection, Tip) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        self.read(|snapshot| {
            let tip = snapshot.tip.ok_or_else(ApiError::unavailable)?;
            read(snapshot.connection, tip)
        })
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("network", &self.network.name)
            .finish_non_exhaustive()
    }
}

/// What a controller returns: the answer object, or the error.
pub type Answer = Result<Map<String, Value>, ApiError>;

/// A controller.
pub type Controller = fn(&Context, &Fields) -> Answer;

/// A route with its path under the base path and the fields of its request.
#[derive(Clone, Copy)]
pub struct RouteSpec {
    /// The path relative to the base path.
    pub path: &'static str,
    /// The fields a request may carry.
    pub allowed: &'static [&'static str],
    /// The fields a request must carry.
    pub required: &'static [&'static str],
    /// The controller.
    pub controller: Controller,
    /// Whether the request names the network (`network_identifier`, judged against this
    /// indexer's); false only for `/network/list`, which asks which networks there are.
    pub network: bool,
}

const ID: &str = "network_identifier";
const BLOCK: &str = "block_identifier";
const VALIDATOR: &str = "validator_identifier";
const ACCOUNT: &str = "account_identifier";

macro_rules! post {
    ($path:expr, [$($allowed:expr),*], [$($required:expr),*], $controller:expr) => {
        RouteSpec {
            path: $path,
            allowed: &[ID, $($allowed),*],
            required: &[ID, $($required),*],
            controller: $controller,
            network: true,
        }
    };
}

// Paged routes use the same two optional fields and the same limits (Fields::paging).
macro_rules! paged {
    ($path:expr, [$($allowed:expr),*], $required:tt, $controller:expr) => {
        post!($path, [$($allowed,)* "offset", "limit"], $required, $controller)
    };
}

/// The routes this process serves, in the order of the specification: the routes it shares with the
/// relay (`api.md` section 7.1), then its own.
pub const ROUTES: &[RouteSpec] = &[
    RouteSpec {
        path: "/network/list",
        allowed: &["metadata"],
        required: &[],
        controller: network::list,
        network: false,
    },
    post!("/network/status", ["metadata"], [], network::status),
    post!("/network/options", ["metadata"], [], options::options),
    post!("/network/configuration", [], [], network::configuration),
    post!("/network/fees", ["estimates"], [], fees::fees),
    post!("/block", [BLOCK, "include_raw"], [BLOCK], blocks::block),
    post!(
        "/block/transaction",
        [BLOCK, "transaction_identifier", "include_raw"],
        [BLOCK, "transaction_identifier"],
        blocks::transaction
    ),
    post!(
        "/account/balance",
        [ACCOUNT, BLOCK, "currencies"],
        [ACCOUNT],
        balances::balance
    ),
    post!(
        "/account/all-balances",
        [ACCOUNT, BLOCK, "currencies"],
        [ACCOUNT],
        balances::all_balances
    ),
    paged!(
        "/asset/transactions",
        ["asset_id", "min_block", "max_block"],
        ["asset_id"],
        history::asset_transactions
    ),
    paged!(
        "/asset/holders",
        ["asset_id", BLOCK],
        ["asset_id"],
        history::asset_holders
    ),
    paged!(
        "/lock/list",
        [
            "asset_id",
            "sender",
            "recipient",
            "kind",
            "state",
            "min_block",
            "max_block"
        ],
        [],
        history::lock_list
    ),
    paged!(
        "/swap/list",
        ["offer_id", "maker", "taker", "min_block", "max_block"],
        [],
        history::swap_list
    ),
    paged!(
        "/search/transactions",
        [
            "operator",
            "max_block",
            "min_block",
            "transaction_identifier",
            ACCOUNT,
            "address",
            "currency",
            "status",
            "type",
            "success",
            "sender",
            "recipient",
            "memo"
        ],
        [],
        search::transactions
    ),
    paged!("/events/blocks", [], [], status::block_events),
    paged!(
        "/search/blocks",
        [
            VALIDATOR,
            "min_block",
            "max_block",
            "min_time_ms",
            "max_time_ms"
        ],
        [],
        search::blocks
    ),
    paged!(
        "/search/missed-slots",
        [
            VALIDATOR,
            "min_block",
            "max_block",
            "min_time_ms",
            "max_time_ms"
        ],
        [],
        search::missed_slots
    ),
    paged!(
        "/search/votes",
        ["voter", VALIDATOR, "min_block", "max_block"],
        [],
        search::votes
    ),
    paged!(
        "/account/received",
        [ACCOUNT, "kinds", "currency", "min_block", "max_block"],
        [ACCOUNT],
        account::received
    ),
    post!(
        "/account/keys",
        [
            ACCOUNT,
            "include_keys",
            "min_block",
            "max_block",
            "offset",
            "limit"
        ],
        [ACCOUNT],
        account::keys
    ),
    paged!(
        "/validator/rounds",
        [VALIDATOR, "min_round", "max_round"],
        [VALIDATOR],
        validator::rounds
    ),
    paged!(
        "/validator/terms",
        [VALIDATOR, BLOCK],
        [VALIDATOR],
        terms::terms
    ),
    paged!(
        "/validator/sharing",
        [VALIDATOR, BLOCK, "voter", "window_days"],
        [VALIDATOR],
        sharing::sharing
    ),
    paged!(
        "/validator/declarations",
        [VALIDATOR, BLOCK],
        [VALIDATOR],
        declarations::declarations
    ),
    post!(
        "/validator/funding",
        [VALIDATOR, BLOCK],
        [VALIDATOR],
        sharing::funding
    ),
    post!(
        "/validator/reliability",
        [VALIDATOR, BLOCK, "windows"],
        [VALIDATOR],
        sharing::reliability
    ),
    paged!("/validator/snapshot", [BLOCK], [], snapshot::snapshot),
    paged!("/name/list", ["prefix", BLOCK], [], names::list),
    post!("/indexer/status", [], [], status::indexer_status),
    paged!(
        "/validator/penalties",
        [VALIDATOR, BLOCK],
        [VALIDATOR],
        finality::penalties
    ),
    paged!(
        "/finality/rounds",
        ["min_round", "max_round"],
        [],
        finality::rounds
    ),
];

/// The routes of `api.md` that read the pool or the live state, and the relay's document: the relay
/// serves them and the indexer answers `not_supported` with `details.served_by` set to `relay`
/// (`indexer.md` section 1), on every network (the relay's asset release routes are served only
/// where their feature is in force).
pub const RELAY_ONLY: &[&str] = &[
    "/mempool",
    "/mempool/transaction",
    "/transaction/submit",
    "/account/details",
    "/validator/list",
    "/validator",
    "/validator/voters",
    "/round/validators",
    "/name",
    "/asset/list",
    "/asset",
    "/finality/status",
    "/finality/stall",
    "/finality/validator",
    "/finality/evidence",
    "/finality/election",
    "/finality/configuration",
    "/finality/proof",
    "/asset/exits",
    "/lock",
    "/account/locks",
    "/api.json",
];

/// The routes of Mesh that neither process serves: the indexer answers them as the relay does, with
/// `not_supported` and no `served_by` (`api.md` section 7.1).
pub const NOT_SERVED: &[&str] = &[
    "/account/coins",
    "/call",
    "/construction/derive",
    "/construction/preprocess",
    "/construction/metadata",
    "/construction/payloads",
    "/construction/combine",
    "/construction/parse",
    "/construction/hash",
    "/construction/submit",
];

/// An answer as plain values.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body.
    pub body: Value,
}

impl Reply {
    /// The reply that carries `error`.
    pub fn error(error: &ApiError) -> Reply {
        Reply {
            status: error.status(),
            body: error.body(),
        }
    }
}

/// A request as plain values: the path under the base path, the method, the content type header
/// and the body.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The path relative to the base path (`/search/blocks`).
    pub path: &'a str,
    /// The HTTP method.
    pub method: &'a str,
    /// The `Content-Type` header, when there is one.
    pub content_type: Option<&'a str>,
    /// The body.
    pub body: &'a [u8],
}

/// Whether the `Content-Type` header value `value` names JSON: the media type `application/json`
/// (any case), with parameters allowed.
pub fn is_json_content_type(value: &str) -> bool {
    let media = value.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

/// The route a request names: `route_not_found` for another path (`not_supported` for a route of
/// the relay or of Mesh), `method_not_allowed` for another method.
pub fn find(path: &str, method: &str) -> Result<&'static RouteSpec, ApiError> {
    // The event stream is `GET`; the server answers it before this, so a request that gets here
    // for it has another method.
    if path == "/events" {
        return Err(ApiError::new(ApiCode::MethodNotAllowed).with("allow", "GET"));
    }
    let Some(spec) = ROUTES.iter().find(|spec| spec.path == path) else {
        return Err(if RELAY_ONLY.contains(&path) {
            ApiError::new(ApiCode::NotSupported).with("served_by", "relay")
        } else if NOT_SERVED.contains(&path) {
            ApiError::new(ApiCode::NotSupported)
        } else {
            ApiError::new(ApiCode::RouteNotFound)
        });
    };
    if method == "POST" {
        Ok(spec)
    } else {
        Err(ApiError::new(ApiCode::MethodNotAllowed).with("allow", "POST"))
    }
}

/// The reply to `request`: the first step that refuses is the answer. The steps are the route
/// (`route_not_found`), the method (`method_not_allowed`), the content type
/// (`unsupported_media_type`), the body limit (`payload_too_large`), the body as one JSON object,
/// the shape of the object, the network, and then the controller.
pub fn respond(context: &Context, request: Request<'_>) -> Reply {
    let answer = find(request.path, request.method)
        .and_then(|spec| run(context, spec, request.content_type, request.body));
    match answer {
        Ok(answer) => Reply {
            status: 200,
            body: Value::Object(answer),
        },
        Err(error) => Reply::error(&error),
    }
}

/// The steps from the content type on, for a route that has been found.
pub fn run(context: &Context, spec: &RouteSpec, content_type: Option<&str>, body: &[u8]) -> Answer {
    // A route of the asset release exists only where its feature is in force for the next block.
    if !history::served_now(context, spec)? {
        return Err(ApiError::new(ApiCode::RouteNotFound));
    }
    if !content_type.is_some_and(is_json_content_type) {
        return Err(ApiError::new(ApiCode::UnsupportedMediaType));
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(ApiError::new(ApiCode::PayloadTooLarge));
    }
    let fields = Fields::from_body(body)?;
    if context.reader.activation.is_some()
        && matches!(
            spec.path,
            "/block" | "/block/transaction" | "/search/transactions"
        )
    {
        let mut allowed = spec.allowed.to_vec();
        allowed.push("history_version");
        fields.shape(&allowed, spec.required)?;
        fields.number("history_version", 1, 1)?;
    } else {
        fields.shape(spec.allowed, spec.required)?;
    }
    if spec.network {
        check_network(context, &fields)?;
    }
    (spec.controller)(context, &fields)
}

/// The offset from which a page is a heavy read whatever it is narrowed by: the page is found by
/// reading and dropping that many rows.
pub const HEAVY_OFFSET: u64 = 1_000;

/// The routes that read the registry, read the whole history of an asset, an account's keys or a
/// validator's memos, or measure validator history: every request is a heavy read.
const ALWAYS_HEAVY: &[&str] = &[
    "/account/keys",
    "/validator/declarations",
    "/name/list",
    "/asset/holders",
    "/validator/snapshot",
    "/validator/sharing",
    "/validator/funding",
    "/validator/reliability",
];

/// The list routes that are cheap while the page is near the start and read (and drop) every row
/// before it otherwise: a request from [`HEAVY_OFFSET`] on is a heavy read.
const DEEP_PAGED: &[&str] = &[
    "/asset/transactions",
    "/lock/list",
    "/swap/list",
    "/finality/rounds",
    "/validator/penalties",
    "/validator/rounds",
    "/validator/terms",
    "/account/received",
];

/// The search routes and the fields of each that narrow it to one key: a request of the route
/// that names none of them reads (and counts) the whole range of the chain.
const NARROWED_BY: &[(&str, &[&str])] = &[
    (
        "/search/transactions",
        &[
            "transaction_identifier",
            ACCOUNT,
            "address",
            "sender",
            "recipient",
            "memo",
        ],
    ),
    ("/search/blocks", &[VALIDATOR]),
    ("/search/missed-slots", &[VALIDATOR]),
    ("/search/votes", &["voter", VALIDATOR]),
];

/// Whether the request `body` to `spec` is a heavy read: a request for the name registry, the
/// holders of an asset, the key history of an account, the declarations or the measurements of a
/// validator, to a list route for a page from
/// [`HEAVY_OFFSET`] on, or to a search route that is not narrowed by a key, asks for a page from
/// [`HEAVY_OFFSET`] on, or joins its conditions with `or`. A body that is not a JSON object is
/// not heavy unless its route always is: the request is refused before it reads anything. The
/// server lets a few heavy reads run at once and a client one, and keeps the other connections of
/// the index for the rest.
pub fn is_heavy(spec: &RouteSpec, body: &[u8]) -> bool {
    if ALWAYS_HEAVY.contains(&spec.path) {
        return true;
    }
    let paged = DEEP_PAGED.contains(&spec.path);
    let narrowing = NARROWED_BY.iter().find(|(path, _)| *path == spec.path);
    if !paged && narrowing.is_none() {
        return false;
    }
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let deep = map
        .get("offset")
        .and_then(Value::as_u64)
        .is_some_and(|offset| offset >= HEAVY_OFFSET);
    let Some((_, narrowing)) = narrowing else {
        return deep;
    };
    let either = map.get("operator").and_then(Value::as_str) == Some("or");
    deep || either || !narrowing.iter().any(|name| map.get(*name).is_some())
}

/// `refusal` for a request that is refused before its body is read, unless the route is one of
/// the asset release that is not served now: `route_not_found` comes first, as in [`run`].
pub fn refuse_early(context: &Context, spec: &RouteSpec, refusal: ApiError) -> ApiError {
    match history::served_now(context, spec) {
        Ok(true) => refusal,
        Ok(false) => ApiError::new(ApiCode::RouteNotFound),
        Err(error) => error,
    }
}

/// The `NetworkIdentifier` of this indexer.
pub fn network_identifier(context: &Context) -> Value {
    json!({ "blockchain": text::BLOCKCHAIN, "network": context.network.name })
}

#[cfg(test)]
mod heavy_tests {
    use super::*;

    fn heavy(path: &str, body: &Value) -> bool {
        let spec = ROUTES
            .iter()
            .find(|spec| spec.path == path)
            .expect("a route");
        is_heavy(spec, body.to_string().as_bytes())
    }

    #[test]
    fn searches_without_a_key_or_from_deep_in_the_list_and_the_measurements_are_heavy() {
        let id = json!({ "network_identifier": { "blockchain": "iceroot", "network": "x" } });
        assert!(heavy("/search/blocks", &id));
        assert!(heavy("/search/transactions", &json!({ "limit": 5 })));
        assert!(heavy("/search/votes", &json!({ "min_block": 3 })));
        assert!(heavy("/validator/snapshot", &id));
        assert!(heavy("/name/list", &json!({"prefix": "ab"})));
        assert!(heavy(
            "/validator/funding",
            &json!({ "validator_identifier": {} })
        ));
        // A key narrows the search, unless the page starts deep or the conditions are joined by or.
        assert!(!heavy(
            "/search/blocks",
            &json!({ "validator_identifier": {} })
        ));
        assert!(!heavy(
            "/search/transactions",
            &json!({ "sender": "a", "offset": 999 })
        ));
        assert!(heavy(
            "/search/transactions",
            &json!({ "sender": "a", "offset": 1_000 })
        ));
        assert!(heavy(
            "/search/transactions",
            &json!({ "sender": "a", "operator": "or" })
        ));
        // Other routes, and a body that is no object, are not heavy.
        assert!(!heavy("/block", &id));
        assert!(heavy("/account/keys", &id));
        assert!(heavy("/validator/declarations", &json!({ "limit": 1 })));
        assert!(!heavy("/account/balance", &id));
        assert!(!heavy("/indexer/status", &id));
        let spec = ROUTES
            .iter()
            .find(|spec| spec.path == "/search/blocks")
            .expect("a route");
        assert!(!is_heavy(spec, b"[1]"));
        assert!(!is_heavy(spec, b"not json"));
    }

    /// The routes whose read does not grow with a history: one block, the newest rows of an
    /// account, a page by key, or values the process holds.
    const BOUNDED: &[&str] = &[
        "/network/list",
        "/network/status",
        "/network/options",
        "/network/configuration",
        "/network/fees",
        "/block",
        "/block/transaction",
        "/account/balance",
        "/events/blocks",
        "/indexer/status",
        // One seek for each asset the account ever held, and the locks it is a party of: an entry
        // for each asset, whatever the history.
        "/account/all-balances",
    ];

    /// A new route is classed when it is added: a route that reads the rows of a history belongs
    /// in one of the three lists of [`is_heavy`], any other in `BOUNDED`.
    #[test]
    fn every_route_is_classed_once() {
        let narrowed: Vec<&str> = NARROWED_BY.iter().map(|(path, _)| *path).collect();
        let lists = [ALWAYS_HEAVY, DEEP_PAGED, &narrowed, BOUNDED];
        let named = |path: &str| lists.iter().filter(|list| list.contains(&path)).count();
        let paths = ROUTES.iter().map(|spec| spec.path);
        let wrong: Vec<&str> = paths.filter(|path| named(path) != 1).collect();
        assert!(wrong.is_empty(), "in no list, or in two: {wrong:?}");
        for path in lists.iter().flat_map(|list| list.iter()) {
            assert!(ROUTES.iter().any(|spec| spec.path == *path), "{path}");
        }
        // A list that is only heavy from a deep page on has pages.
        for path in DEEP_PAGED {
            let spec = ROUTES.iter().find(|spec| spec.path == *path);
            assert!(
                spec.is_some_and(|spec| spec.allowed.contains(&"offset")),
                "{path}"
            );
        }
    }

    #[test]
    fn asset_holders_are_always_heavy() {
        let spec = ROUTES
            .iter()
            .find(|spec| spec.path == "/asset/holders")
            .expect("a route");
        assert!(is_heavy(spec, b"{}"));
        assert!(is_heavy(
            spec,
            json!({ "asset_id": "00" }).to_string().as_bytes()
        ));
        assert!(is_heavy(
            spec,
            json!({ "asset_id": "00", "limit": 1, "offset": 0, "block_identifier": {} })
                .to_string()
                .as_bytes()
        ));
        assert!(is_heavy(spec, b"[1]"));
        assert!(is_heavy(spec, b"not json"));
    }

    #[test]
    fn lists_are_heavy_from_the_deep_offset_on() {
        for path in DEEP_PAGED {
            assert!(!heavy(path, &json!({})), "{path}");
            assert!(!heavy(path, &json!({ "limit": 50 })), "{path}");
            assert!(!heavy(path, &json!({ "offset": 0 })), "{path}");
            assert!(
                !heavy(path, &json!({ "offset": HEAVY_OFFSET - 1 })),
                "{path}"
            );
            assert!(heavy(path, &json!({ "offset": HEAVY_OFFSET })), "{path}");
            assert!(heavy(path, &json!({ "offset": 1_000_000 })), "{path}");
            let spec = ROUTES
                .iter()
                .find(|spec| spec.path == *path)
                .expect("a route");
            assert!(!is_heavy(spec, b"[1]"), "{path}");
            assert!(!is_heavy(spec, b"not json"), "{path}");
        }
    }
}
