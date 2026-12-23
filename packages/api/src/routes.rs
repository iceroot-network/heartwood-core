//! The route table of the relay (`docs/spec/api.md` sections 4 and 7.1) and the dispatch from a
//! route to its controller. The table holds, per route, the fields the request may and must carry
//! (section 4's tables), so the dispatcher judges the shape of every request the same way before
//! a controller runs. This file is fixed by the step that created it; the groups write the
//! controllers it calls.

use crate::context::ApiContext;
use crate::controllers::{
    assets, blockchain, blocks, finality, finality_rules, locks, names, node, rounds, transactions,
    validators, votes, wallets,
};
use crate::errors::{ApiCode, ApiError};
use crate::plugins::rate_limit::ClientKey;
use crate::request::{Fields, check_network};
use crate::response::Answer;

/// The HTTP method of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `POST` with a JSON object.
    Post,
    /// `GET`, for `/api.json` and the indexer's event stream.
    Get,
}

/// The process that serves a route this process does not (`details.served_by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    /// The indexer.
    Indexer,
    /// No process: the route is a Mesh route that IceRoot does not serve.
    Nobody,
}

/// A route of the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `/network/list`.
    NetworkList,
    /// `/network/status`.
    NetworkStatus,
    /// `/network/options`.
    NetworkOptions,
    /// `/network/configuration`.
    NetworkConfiguration,
    /// `/network/fees`.
    NetworkFees,
    /// `/block`.
    Block,
    /// `/block/transaction`.
    BlockTransaction,
    /// `/mempool`.
    Mempool,
    /// `/mempool/transaction`.
    MempoolTransaction,
    /// `/account/balance`.
    AccountBalance,
    /// `/account/all-balances`.
    AccountAllBalances,
    /// `/account/details`.
    AccountDetails,
    /// `/transaction/submit`.
    TransactionSubmit,
    /// `/validator/list`.
    ValidatorList,
    /// `/validator`.
    Validator,
    /// `/validator/voters`.
    ValidatorVoters,
    /// `/round/validators`.
    RoundValidators,
    /// `/finality/status`.
    FinalityStatus,
    /// `/finality/stall`.
    FinalityStall,
    /// `/finality/validator`.
    FinalityValidator,
    /// `/finality/evidence`.
    FinalityEvidence,
    /// `/finality/election`.
    FinalityElection,
    /// `/finality/configuration`.
    FinalityConfiguration,
    /// `/finality/proof`.
    FinalityProof,
    /// `/name`.
    Name,
    /// `/asset/list`.
    AssetList,
    /// `/asset`.
    Asset,
    /// `/asset/exits`, served where the asset layer is in force.
    AssetExits,
    /// `/lock`, served where a lock feature is in force.
    Lock,
    /// `/account/locks`, served where a lock feature is in force.
    AccountLocks,
    /// `GET /api.json`.
    ApiJson,
    /// A route this process does not serve: HTTP 501 `not_supported`.
    Unsupported(Served),
}

/// A route with its path under the base path and the fields of its request.
#[derive(Debug, Clone, Copy)]
pub struct RouteSpec {
    /// The path relative to the base path.
    pub path: &'static str,
    /// The method.
    pub method: Method,
    /// The route.
    pub route: Route,
    /// The fields a request may carry (`network_identifier` included where the route takes it).
    pub allowed: &'static [&'static str],
    /// The fields a request must carry.
    pub required: &'static [&'static str],
    /// Whether the request names the network (`network_identifier`, judged for `network_mismatch`).
    pub network: bool,
}

const ID: &str = "network_identifier";
const PAGE: [&str; 2] = ["offset", "limit"];

macro_rules! post {
    ($path:expr, $route:expr, [$($allowed:expr),*], [$($required:expr),*], $network:expr) => {
        RouteSpec {
            path: $path,
            method: Method::Post,
            route: $route,
            allowed: &[$($allowed),*],
            required: &[$($required),*],
            network: $network,
        }
    };
}

macro_rules! unsupported {
    ($method:expr, $path:expr, $served:expr) => {
        RouteSpec {
            path: $path,
            method: $method,
            route: Route::Unsupported($served),
            allowed: &[],
            required: &[],
            network: false,
        }
    };
}

/// Every route, in the order of the specification: the relay's, then the routes it answers with
/// `not_supported` (section 4.21 and the indexer's routes, section 7.1).
pub const ROUTES: &[RouteSpec] = &[
    post!("/network/list", Route::NetworkList, ["metadata"], [], false),
    post!(
        "/network/status",
        Route::NetworkStatus,
        [ID, "metadata"],
        [ID],
        true
    ),
    post!(
        "/network/options",
        Route::NetworkOptions,
        [ID, "metadata"],
        [ID],
        true
    ),
    post!(
        "/network/configuration",
        Route::NetworkConfiguration,
        [ID],
        [ID],
        true
    ),
    post!(
        "/network/fees",
        Route::NetworkFees,
        [ID, "estimates"],
        [ID],
        true
    ),
    post!(
        "/block",
        Route::Block,
        [ID, "block_identifier", "include_raw"],
        [ID, "block_identifier"],
        true
    ),
    post!(
        "/block/transaction",
        Route::BlockTransaction,
        [
            ID,
            "block_identifier",
            "transaction_identifier",
            "include_raw"
        ],
        [ID, "block_identifier", "transaction_identifier"],
        true
    ),
    post!(
        "/mempool",
        Route::Mempool,
        [ID, "offset", "limit"],
        [ID],
        true
    ),
    post!(
        "/mempool/transaction",
        Route::MempoolTransaction,
        [ID, "transaction_identifier", "include_raw"],
        [ID, "transaction_identifier"],
        true
    ),
    post!(
        "/account/balance",
        Route::AccountBalance,
        [ID, "account_identifier", "block_identifier", "currencies"],
        [ID, "account_identifier"],
        true
    ),
    post!(
        "/account/all-balances",
        Route::AccountAllBalances,
        [ID, "account_identifier", "block_identifier", "currencies"],
        [ID, "account_identifier"],
        true
    ),
    post!(
        "/account/details",
        Route::AccountDetails,
        [ID, "account_identifier", "include_keys"],
        [ID, "account_identifier"],
        true
    ),
    post!(
        "/transaction/submit",
        Route::TransactionSubmit,
        [ID, "transactions"],
        [ID, "transactions"],
        true
    ),
    post!(
        "/validator/list",
        Route::ValidatorList,
        [ID, "status", PAGE[0], PAGE[1], "include_keys"],
        [ID],
        true
    ),
    post!(
        "/validator",
        Route::Validator,
        [ID, "validator_identifier", "include_keys"],
        [ID, "validator_identifier"],
        true
    ),
    post!(
        "/validator/voters",
        Route::ValidatorVoters,
        [ID, "validator_identifier", PAGE[0], PAGE[1]],
        [ID, "validator_identifier"],
        true
    ),
    post!(
        "/round/validators",
        Route::RoundValidators,
        [ID, "round"],
        [ID],
        true
    ),
    post!(
        "/finality/status",
        Route::FinalityStatus,
        [ID, "metadata"],
        [ID],
        true
    ),
    post!("/finality/stall", Route::FinalityStall, [ID], [ID], true),
    post!(
        "/finality/validator",
        Route::FinalityValidator,
        [ID, "validator_identifier"],
        [ID, "validator_identifier"],
        true
    ),
    post!(
        "/finality/evidence",
        Route::FinalityEvidence,
        [ID, "validator_identifier", PAGE[0], PAGE[1]],
        [ID, "validator_identifier"],
        true
    ),
    post!(
        "/finality/election",
        Route::FinalityElection,
        [ID, PAGE[0], PAGE[1]],
        [ID],
        true
    ),
    post!(
        "/finality/configuration",
        Route::FinalityConfiguration,
        [ID],
        [ID],
        true
    ),
    post!(
        "/finality/proof",
        Route::FinalityProof,
        [
            ID,
            "block_identifier",
            "trusted_block_identifier",
            "successor"
        ],
        [ID, "block_identifier", "trusted_block_identifier"],
        true
    ),
    post!("/name", Route::Name, [ID, "name"], [ID, "name"], true),
    // The list filters apply only where the asset layer is in force:
    // `assets::list` refuses them as unknown fields elsewhere.
    post!(
        "/asset/list",
        Route::AssetList,
        [
            ID, PAGE[0], PAGE[1], "creator", "symbol", "holder", "pending"
        ],
        [ID],
        true
    ),
    post!(
        "/asset",
        Route::Asset,
        [ID, "asset_id"],
        [ID, "asset_id"],
        true
    ),
    post!(
        "/asset/exits",
        Route::AssetExits,
        [ID, "asset_id", PAGE[0], PAGE[1]],
        [ID, "asset_id"],
        true
    ),
    post!("/lock", Route::Lock, [ID, "lock_id"], [ID, "lock_id"], true),
    post!(
        "/account/locks",
        Route::AccountLocks,
        [
            ID,
            "account_identifier",
            "role",
            "kind",
            "state",
            PAGE[0],
            PAGE[1]
        ],
        [ID, "account_identifier"],
        true
    ),
    RouteSpec {
        path: "/api.json",
        method: Method::Get,
        route: Route::ApiJson,
        allowed: &[],
        required: &[],
        network: false,
    },
    unsupported!(Method::Post, "/account/coins", Served::Nobody),
    unsupported!(Method::Post, "/call", Served::Nobody),
    unsupported!(Method::Post, "/construction/derive", Served::Nobody),
    unsupported!(Method::Post, "/construction/preprocess", Served::Nobody),
    unsupported!(Method::Post, "/construction/metadata", Served::Nobody),
    unsupported!(Method::Post, "/construction/payloads", Served::Nobody),
    unsupported!(Method::Post, "/construction/combine", Served::Nobody),
    unsupported!(Method::Post, "/construction/parse", Served::Nobody),
    unsupported!(Method::Post, "/construction/hash", Served::Nobody),
    unsupported!(Method::Post, "/construction/submit", Served::Nobody),
    unsupported!(Method::Post, "/events/blocks", Served::Indexer),
    unsupported!(Method::Post, "/search/transactions", Served::Indexer),
    unsupported!(Method::Post, "/search/blocks", Served::Indexer),
    unsupported!(Method::Post, "/search/missed-slots", Served::Indexer),
    unsupported!(Method::Post, "/search/votes", Served::Indexer),
    unsupported!(Method::Post, "/account/received", Served::Indexer),
    unsupported!(Method::Post, "/account/keys", Served::Indexer),
    unsupported!(Method::Post, "/validator/rounds", Served::Indexer),
    unsupported!(Method::Post, "/validator/terms", Served::Indexer),
    unsupported!(Method::Post, "/validator/sharing", Served::Indexer),
    unsupported!(Method::Post, "/validator/declarations", Served::Indexer),
    unsupported!(Method::Post, "/validator/funding", Served::Indexer),
    unsupported!(Method::Post, "/validator/reliability", Served::Indexer),
    unsupported!(Method::Post, "/validator/snapshot", Served::Indexer),
    unsupported!(Method::Post, "/name/list", Served::Indexer),
    unsupported!(Method::Post, "/indexer/status", Served::Indexer),
    unsupported!(Method::Post, "/validator/penalties", Served::Indexer),
    unsupported!(Method::Post, "/finality/rounds", Served::Indexer),
    unsupported!(Method::Post, "/asset/transactions", Served::Indexer),
    unsupported!(Method::Post, "/asset/holders", Served::Indexer),
    unsupported!(Method::Post, "/lock/list", Served::Indexer),
    unsupported!(Method::Post, "/swap/list", Served::Indexer),
    unsupported!(Method::Get, "/events", Served::Indexer),
];

/// Whether `route` is served on this network now. The routes the asset release adds exist only where
/// one of its features is in force for the next block; elsewhere they are `route_not_found`, which is
/// what every network answered before the release (`docs/spec/api.md` 4.19 and 4.29).
pub fn served_now(context: &ApiContext, route: Route) -> bool {
    match route {
        Route::AssetExits => {
            let (tip, round) = crate::render::head(context);
            crate::render::next_params(context, &round, tip.height)
                .seedbed_features()
                .assets
        }
        Route::Lock | Route::AccountLocks => locks::locks_in_force(context),
        _ => true,
    }
}

/// The error of a route this process does not serve.
pub fn not_supported(served: Served) -> ApiError {
    let error = ApiError::new(ApiCode::NotSupported);
    match served {
        Served::Indexer => error.with("served_by", "indexer"),
        Served::Nobody => error,
    }
}

/// Judge the shape of the request and its network, then call the route's controller. `fields` is
/// the request object (an empty object for a `GET`).
pub async fn dispatch(
    context: &ApiContext,
    spec: &RouteSpec,
    fields: &Fields,
    client: ClientKey,
) -> Answer {
    if let Route::Unsupported(served) = spec.route {
        return Err(not_supported(served));
    }
    if context.chain.history_enabled()
        && matches!(spec.route, Route::Block | Route::BlockTransaction)
    {
        let mut allowed = spec.allowed.to_vec();
        allowed.push("history_version");
        fields.shape(&allowed, spec.required)?;
    } else {
        fields.shape(spec.allowed, spec.required)?;
    }
    if spec.network {
        check_network(context, fields)?;
    }
    match spec.route {
        Route::NetworkList => node::list(context, fields).await,
        Route::NetworkStatus => blockchain::status(context, fields).await,
        Route::NetworkOptions => node::options(context, fields).await,
        Route::NetworkConfiguration => node::configuration(context, fields).await,
        Route::NetworkFees => node::fees(context, fields).await,
        Route::Block => blocks::block(context, fields).await,
        Route::BlockTransaction => blocks::transaction(context, fields).await,
        Route::Mempool => transactions::mempool(context, fields).await,
        Route::MempoolTransaction => transactions::mempool_transaction(context, fields).await,
        Route::AccountBalance => wallets::balance(context, fields).await,
        Route::AccountAllBalances => wallets::all_balances(context, fields).await,
        Route::AccountDetails => wallets::details(context, fields).await,
        Route::TransactionSubmit => transactions::submit(context, fields, client).await,
        Route::ValidatorList => validators::list(context, fields).await,
        Route::Validator => validators::one(context, fields).await,
        Route::ValidatorVoters => votes::voters(context, fields).await,
        Route::RoundValidators => rounds::validators(context, fields).await,
        Route::FinalityStatus => finality::status(context, fields).await,
        Route::FinalityStall => finality_rules::stall(context, fields).await,
        Route::FinalityValidator => finality_rules::validator(context, fields).await,
        Route::FinalityEvidence => finality_rules::evidence(context, fields).await,
        Route::FinalityElection => finality_rules::election(context, fields).await,
        Route::FinalityConfiguration => finality_rules::configuration(context, fields).await,
        Route::FinalityProof => finality::proof::proof(context, fields).await,
        Route::Name => names::name(context, fields).await,
        Route::AssetList => assets::list(context, fields).await,
        Route::Asset => assets::one(context, fields).await,
        Route::AssetExits => assets::exits(context, fields).await,
        Route::Lock => locks::one(context, fields).await,
        Route::AccountLocks => locks::account_locks(context, fields).await,
        Route::ApiJson => node::api_json(context).await,
        Route::Unsupported(served) => Err(not_supported(served)),
    }
}
