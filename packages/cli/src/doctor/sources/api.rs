//! The relay's API, read on a loopback address only.
//!
//! The node API (`docs/spec/api.md`) answers `POST` of one JSON object on every route under
//! `/api`. The doctor reads six routes: `/network/list` (the network's name, which every
//! other request names), `/network/status` (the tip, the sync status, the chain's identity and,
//! when the operator discloses them, the peers), `/network/options` (the node's version),
//! `/network/configuration` (the chain's identity and the block time in force), `/block` (one
//! block by height), `/name` (a validator address for an explicit selector) and `/validator` (a
//! validator's status on the chain).
//!
//! The address rule: the configured API host when it is a loopback address (a devnet node's API
//! listens on its own `127.0.0.x`), `127.0.0.1` or `::1` when the API binds a wildcard address,
//! and no read at all when the API is disabled or bound to a specific address that is not
//! loopback. At most [`MAX_REQUESTS`] requests a run ([`Budget`]), each step within
//! [`STEP_TIMEOUT`], no retry; an answer of 429 (the API's rate limit) gives `unknown` with that
//! reason, and one of 503 (the node is starting, stopping or overloaded) the reason
//! [`Reason::NodeUnavailable`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use heartwood_kernel::Clock;
use serde_json::{Value, json};

use crate::doctor::report::{Id, IdKind};
use crate::doctor::seams::{DoctorApi, RelayFacts};
use crate::doctor::sources::ParseError;
use crate::doctor::view::{Budget, Reason, Source, Unknown};
use crate::errors::HttpError;

/// The most requests a run sends.
pub const MAX_REQUESTS: u32 = 12;
/// The time each step of a request may take.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(1);
/// The base path of the API.
pub const BASE_PATH: &str = "/api";
/// The one blockchain name a node of this chain gives in a network identifier.
pub const BLOCKCHAIN: &str = "iceroot";

/// The network a node serves: the `NetworkIdentifier` that every request but the first names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiNetwork {
    /// The network's name, as `/network/list` gives it.
    pub network: String,
}

/// What `/network/status` says, whole. The checks read the typed facts below, which are made from
/// it; the view reads the route once a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiNetworkStatus {
    /// `sync_status.current_index`: the height of the last applied block.
    pub current_index: u32,
    /// `sync_status.target_index`: the median of the connected peers' heights, capped by the
    /// relay's clock; absent when no peer reports a height.
    pub target_index: Option<u32>,
    /// Whether `sync_status.stage` is `syncing`. The stages `idle` and `upgrade_required` (a relay
    /// that holds below an activation its software does not know) are not.
    pub syncing: bool,
    /// `sync_status.synced`.
    pub synced: bool,
    /// `current_block_identifier.hash`: the tip's id.
    pub tip_id: String,
    /// `current_block_timestamp`: the tip's time, milliseconds since 1970.
    pub tip_time_ms: i64,
    /// `genesis_block_identifier.hash`.
    pub genesis_id: String,
    /// `metadata.chain_id`.
    pub chain_id: u64,
    /// `peers`, present only when the operator discloses them.
    pub peers: Option<Vec<ApiPeer>>,
    /// `metadata.unknown_activation`: the activation seated validators announce that the relay's
    /// software does not know. A relay of a release that does not report it, and an answer that
    /// does not read as one, give none. A status in the stage `upgrade_required` always has one.
    pub activation: Option<ApiActivation>,
}

/// An activation seated validators announce that the relay's software does not know, as
/// `metadata.unknown_activation` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiActivation {
    /// The height it takes effect at.
    pub height: u32,
    /// The protocol version from that height.
    pub protocol_version: u32,
    /// The seated validators that announce it.
    pub seats: u32,
    /// The network's seats.
    pub of: u32,
    /// Whether the relay holds below it: `sync_status.stage` is `upgrade_required` or the
    /// announcement says `upgrade_required`; a relay that does not say holds nothing.
    pub held: bool,
}

/// The activation in `status`'s `metadata.unknown_activation`, when it reads as one.
fn activation(status: &Value) -> Option<ApiActivation> {
    let announced = status.pointer("/metadata/unknown_activation")?;
    Some(ApiActivation {
        height: number(announced, "height")?,
        protocol_version: number(announced, "protocol_version")?,
        seats: number(announced, "seats")?,
        of: number(announced, "of")?,
        held: (announced.get("upgrade_required")).and_then(Value::as_bool) == Some(true),
    })
}

/// The relay's sync state, from `/network/status`: whether it considers itself synced, its height
/// and how many blocks it is behind its peers' median height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiStatus {
    /// Whether the relay considers itself synced.
    pub synced: bool,
    /// Its height.
    pub now: u32,
    /// How many blocks it is behind the network.
    pub blocks_count: i64,
    /// The activation seated validators announce that its software does not know, if any.
    pub activation: Option<ApiActivation>,
}

/// Whether the relay is syncing, and how far it is from its peers' median height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiSyncing {
    /// Whether it is syncing.
    pub syncing: bool,
    /// The blocks left.
    pub blocks: i64,
    /// Its height.
    pub height: u32,
}

/// What `/network/configuration` says that the doctor reads: the chain's identity and the block
/// time in force at the tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiNetworkConfiguration {
    /// `chain_id`.
    pub chain_id: u64,
    /// `genesis_hash`.
    pub genesis_id: String,
    /// `milestone.blockTime`: the block time in seconds.
    pub block_time_s: u32,
}

/// The node's version and the block time in force: read from `/network/options`
/// (`version.node_version`) and `/network/configuration` (`milestone.blockTime`). A field is
/// absent when the route that gives it could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiConfiguration {
    /// The node's version, as the API gives it; checks keep it only as a version id.
    pub core_version: Option<String>,
    /// The block time, in seconds, at the tip.
    pub block_time_s: Option<u32>,
}

/// One entry of the `peers` list of `/network/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiPeer {
    /// Its node id, 64 lowercase hexadecimal digits.
    pub node_id: String,
    /// Its address, when the source gives one. The API's `Peer` has none, so the reader leaves it
    /// out.
    pub ip: Option<IpAddr>,
    /// Its height, when it reported one.
    pub height: Option<u32>,
    /// Its version, as the peer reported it: untrusted text.
    pub version: Option<String>,
}

/// The peers of a relay that discloses them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiPeers {
    /// How many peers are connected.
    pub total_count: u32,
    /// The peers read.
    pub peers: Vec<ApiPeer>,
}

/// A block of the API: its id and height, and the facts the node gives about its slot.
/// (The generator fields stay empty: the API names a block's producer by address, not by key.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiBlock {
    /// Its id.
    pub id: String,
    /// Its height.
    pub height: u32,
    /// Its slot's first second, in seconds since the network epoch.
    pub timestamp: Option<u32>,
    /// Its generator's public key.
    pub generator_public_key: Option<String>,
    /// Its generator's username.
    pub name: Option<String>,
}

/// What a read of the API needs.
pub struct ApiContext<'a> {
    /// The HTTP seam.
    pub api: &'a dyn DoctorApi,
    /// Where the API is reached ([`api_address`]).
    pub address: SocketAddr,
    /// The run's budget.
    pub budget: &'a Budget,
    /// The clock, for the run's deadline.
    pub clock: &'a dyn Clock,
}

/// Where the doctor reaches the relay's API, by the address rule.
pub fn api_address(relay: &RelayFacts) -> Result<SocketAddr, Unknown> {
    let unknown = |reason| Unknown::new(Source::Api, reason);
    let bound = relay.api.ok_or(unknown(Reason::ApiOff))?;
    match bound.ip() {
        ip if ip.is_loopback() => Ok(bound),
        IpAddr::V4(ip) if ip.is_unspecified() => Ok((Ipv4Addr::LOCALHOST, bound.port()).into()),
        IpAddr::V6(ip) if ip.is_unspecified() => Ok((Ipv6Addr::LOCALHOST, bound.port()).into()),
        _ => Err(unknown(Reason::ApiNotLoopback)),
    }
}

/// The body of `POST BASE_PATH + route` with the JSON object `request`, taking one request of
/// the budget; 429 gives [`Reason::RateLimited`], 503 [`Reason::NodeUnavailable`], any other
/// status but 200 [`Reason::Unreadable`] (404 is the caller's to read as "none").
pub fn fetch(
    context: &ApiContext<'_>,
    route: &str,
    request: &Value,
) -> Result<(u16, Vec<u8>), Unknown> {
    context.budget.take_request(context.clock.now_ms())?;
    let unknown = |reason| Unknown::new(Source::Api, reason);
    let path = format!("{BASE_PATH}{route}");
    let body = request.to_string();
    let answer = context
        .api
        .post(context.address, &path, body.as_bytes(), STEP_TIMEOUT);
    match answer {
        Ok(response) => match response.status {
            200 | 404 => Ok((response.status, response.body)),
            429 => Err(unknown(Reason::RateLimited)),
            503 => Err(unknown(Reason::NodeUnavailable)),
            _ => Err(unknown(Reason::Unreadable)),
        },
        Err(HttpError::Timeout { .. }) => Err(unknown(Reason::TimedOut)),
        Err(HttpError::NotLoopback { .. }) => Err(unknown(Reason::ApiNotLoopback)),
        Err(HttpError::Response { .. } | HttpError::Body { .. }) => Err(unknown(Reason::Unparsed)),
        Err(HttpError::Status { status: 429, .. }) => Err(unknown(Reason::RateLimited)),
        Err(HttpError::Status { status: 503, .. }) => Err(unknown(Reason::NodeUnavailable)),
        Err(HttpError::Status { .. }) => Err(unknown(Reason::Unreadable)),
        Err(HttpError::Connection { .. }) => Err(unknown(Reason::NotRunning)),
    }
}

/// The JSON object of a 200 answer to `POST route`.
fn document(context: &ApiContext<'_>, route: &str, request: &Value) -> Result<Value, Unknown> {
    let (status, body) = fetch(context, route, request)?;
    let unparsed = |error| Unknown::from_parse(Source::Api, error);
    match status {
        200 => root(&body).map_err(unparsed),
        _ => Err(Unknown::new(Source::Api, Reason::Unreadable)),
    }
}

/// The JSON object of a body.
fn root(body: &[u8]) -> Result<Value, ParseError> {
    match serde_json::from_slice::<Value>(body) {
        Ok(value) if value.is_object() => Ok(value),
        _ => Err(ParseError::Malformed("not a JSON object")),
    }
}

/// A member of `value` as an unsigned number that fits `u32`.
fn number(value: &Value, key: &str) -> Option<u32> {
    u32::try_from(value.get(key)?.as_u64()?).ok()
}

/// A member of `value` as text.
fn text(value: &Value, key: &str) -> Option<String> {
    Some(value.get(key)?.as_str()?.to_owned())
}

/// `document` as `T`, or the unknown for an answer that is not what the API writes.
fn shaped<T>(document: &Value, shape: impl Fn(&Value) -> Option<T>) -> Result<T, Unknown> {
    let parsed = shape(document).ok_or(ParseError::Malformed("unexpected shape"));
    parsed.map_err(|error| Unknown::from_parse(Source::Api, error))
}

/// `POST /api/network/list`: the network the node serves.
pub fn read_network(context: &ApiContext<'_>) -> Result<ApiNetwork, Unknown> {
    let answer = document(context, "/network/list", &json!({}))?;
    shaped(&answer, |answer| {
        let [only] = answer.get("network_identifiers")?.as_array()?.as_slice() else {
            return None;
        };
        let blockchain = only.get("blockchain")?.as_str()?;
        let network = text(only, "network").filter(|_| blockchain == BLOCKCHAIN)?;
        Some(ApiNetwork { network })
    })
}

/// The request body of a route that takes the common fields only.
fn common(network: &ApiNetwork) -> Value {
    json!({
        "network_identifier": { "blockchain": BLOCKCHAIN, "network": network.network },
    })
}

/// Only a validator's registered name has a permanent holder.
pub(crate) fn validator_address(
    context: &ApiContext<'_>,
    network: &ApiNetwork,
    name: &str,
) -> Option<String> {
    let mut request = common(network);
    request.as_object_mut()?.insert("name".into(), json!(name));
    let answer = document(context, "/name", &request).ok()?;
    let record = answer.get("name")?;
    let holder = text(record, "holder")?;
    let registered = record.get("name")? == name && record.get("validator")?.as_bool()?;
    (registered && Id::new(IdKind::Address, &holder).is_some()).then_some(holder)
}

/// A validator's status on the chain, as `/validator` gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiValidatorStatus {
    /// `active`.
    Active,
    /// `resigned_temporary`: no new seat until a revoke of the resignation.
    ResignedTemporary,
    /// `resigned_permanent`: for good.
    ResignedPermanent,
}

/// What `/validator` says of one validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiValidator {
    /// `status`.
    pub status: ApiValidatorStatus,
    /// Whether `resignation.reason` is `inactivity` with its height: an automatic temporary
    /// resignation.
    pub inactivity: bool,
    /// `resignation.height`, the block that applied the automatic resignation.
    pub resigned_at: Option<u32>,
    /// `resignation.earliest_revoke_height`, when the relay gives one.
    pub earliest_revoke: Option<u32>,
}

/// `POST /api/validator`: the status of the validator `id`, an address or a registered name.
pub fn read_validator(
    context: &ApiContext<'_>,
    network: &ApiNetwork,
    id: &str,
) -> Result<ApiValidator, Unknown> {
    let key = if Id::new(IdKind::Address, id).is_some() {
        "address"
    } else {
        "name"
    };
    let mut request = common(network);
    if let Some(object) = request.as_object_mut() {
        object.insert("validator_identifier".into(), json!({ key: id }));
    }
    let answer = document(context, "/validator", &request)?;
    shaped(&answer, |answer| {
        let record = answer.get("validator")?;
        let status = match record.get("status")?.as_str()? {
            "active" => ApiValidatorStatus::Active,
            "resigned_temporary" => ApiValidatorStatus::ResignedTemporary,
            "resigned_permanent" => ApiValidatorStatus::ResignedPermanent,
            _ => return None,
        };
        let resignation = record.get("resignation");
        let reason = resignation.and_then(|r| r.get("reason")?.as_str());
        let resigned_at = resignation.and_then(|r| number(r, "height"));
        Some(ApiValidator {
            status,
            inactivity: reason == Some("inactivity") && resigned_at.is_some(),
            resigned_at,
            earliest_revoke: resignation.and_then(|r| number(r, "earliest_revoke_height")),
        })
    })
}

/// A missing field is allowed. A present field must parse, including an explicit null.
fn optional<T>(
    v: &Value,
    key: &str,
    parse: impl FnOnce(&Value, &str) -> Option<T>,
) -> Option<Option<T>> {
    match v.get(key) {
        None => Some(None),
        Some(_) => parse(v, key).map(Some),
    }
}

/// One `Peer` of the status answer.
fn peer(entry: &Value) -> Option<ApiPeer> {
    let metadata = entry.get("metadata")?;
    metadata.as_object()?;
    Some(ApiPeer {
        node_id: text(entry, "peer_id")?,
        ip: None,
        height: optional(metadata, "height", number)?,
        version: optional(metadata, "version", text)?,
    })
}

/// `POST /api/network/status`.
pub fn read_network_status(
    context: &ApiContext<'_>,
    network: &ApiNetwork,
) -> Result<ApiNetworkStatus, Unknown> {
    let answer = document(context, "/network/status", &common(network))?;
    shaped(&answer, |answer| {
        let sync = answer.get("sync_status")?;
        let stage = sync.get("stage")?.as_str()?;
        let syncing = match stage {
            "syncing" => true,
            "idle" | "upgrade_required" => false,
            _ => return None,
        };
        // A relay that holds below an activation says so in its stage, and its status always
        // carries the announcement; one that does not is not read.
        let activation = match (stage == "upgrade_required", activation(answer)) {
            (true, Some(announced)) => Some(ApiActivation {
                held: true,
                ..announced
            }),
            (true, None) => return None,
            (false, announced) => announced,
        };
        let parse_peers = |v: &Value, key: &str| v.get(key)?.as_array()?.iter().map(peer).collect();
        Some(ApiNetworkStatus {
            current_index: number(sync, "current_index")?,
            target_index: optional(sync, "target_index", number)?,
            syncing,
            synced: sync.get("synced")?.as_bool()?,
            tip_id: text(answer.get("current_block_identifier")?, "hash")?,
            tip_time_ms: answer.get("current_block_timestamp")?.as_i64()?,
            genesis_id: text(answer.get("genesis_block_identifier")?, "hash")?,
            chain_id: answer.pointer("/metadata/chain_id")?.as_u64()?,
            peers: optional(answer, "peers", parse_peers)?,
            activation,
        })
    })
}

/// `POST /api/network/options`: the node's version (`version.node_version`).
pub fn read_node_version(
    context: &ApiContext<'_>,
    network: &ApiNetwork,
) -> Result<String, Unknown> {
    let answer = document(context, "/network/options", &common(network))?;
    shaped(&answer, |answer| {
        text(answer.get("version")?, "node_version")
    })
}

/// `POST /api/network/configuration`: the chain's identity and the block time in force.
pub fn read_network_configuration(
    context: &ApiContext<'_>,
    network: &ApiNetwork,
) -> Result<ApiNetworkConfiguration, Unknown> {
    let answer = document(context, "/network/configuration", &common(network))?;
    shaped(&answer, |answer| {
        Some(ApiNetworkConfiguration {
            chain_id: answer.get("chain_id")?.as_u64()?,
            genesis_id: text(answer, "genesis_hash")?,
            block_time_s: number(answer.get("milestone")?, "blockTime")?,
        })
    })
}

/// The `code` of an error answer (section 3 of the specification).
fn error_code(body: &[u8]) -> Option<u64> {
    serde_json::from_slice::<Value>(body)
        .ok()?
        .get("code")?
        .as_u64()
}

/// The `code` of `block_not_found`.
const BLOCK_NOT_FOUND: u64 = 2000;

/// `POST /api/block` for the block at `height`: `None` when the chain has no such block
/// (`block_not_found`, 404). Its slot's second is `metadata.timestamp_seconds`, counted from the
/// network epoch.
pub fn read_block(
    context: &ApiContext<'_>,
    network: &ApiNetwork,
    height: u32,
) -> Result<Option<ApiBlock>, Unknown> {
    let request = json!({
        "network_identifier": { "blockchain": BLOCKCHAIN, "network": network.network },
        "block_identifier": { "index": height },
    });
    let (status, body) = fetch(context, "/block", &request)?;
    match status {
        404 if error_code(&body) == Some(BLOCK_NOT_FOUND) => return Ok(None),
        200 => {}
        _ => return Err(Unknown::new(Source::Api, Reason::Unreadable)),
    }
    let answer = root(&body).map_err(|error| Unknown::from_parse(Source::Api, error))?;
    shaped(&answer, |answer| {
        let block = answer.get("block")?;
        let identifier = block.get("block_identifier")?;
        // The block answered is the block asked for.
        let index = number(identifier, "index").filter(|index| *index == height)?;
        let timestamp = match block.pointer("/metadata/timestamp_seconds") {
            None => None,
            Some(_) => Some(number(block.get("metadata")?, "timestamp_seconds")?),
        };
        Some(Some(ApiBlock {
            id: text(identifier, "hash")?,
            height: index,
            timestamp,
            generator_public_key: None,
            name: None,
        }))
    })
}

/// The blocks between the node's tip and its peers' median height (0 when it has no peer or is
/// not behind).
fn blocks_left(status: &ApiNetworkStatus) -> i64 {
    let target = status.target_index.unwrap_or(status.current_index);
    i64::from(target.saturating_sub(status.current_index))
}

/// The sync state of the status answer.
pub fn status_of(status: &ApiNetworkStatus) -> ApiStatus {
    ApiStatus {
        synced: status.synced,
        now: status.current_index,
        blocks_count: blocks_left(status),
        activation: status.activation,
    }
}

/// The syncing facts of the status answer.
pub fn syncing_of(status: &ApiNetworkStatus) -> ApiSyncing {
    ApiSyncing {
        syncing: status.syncing,
        blocks: blocks_left(status),
        height: status.current_index,
    }
}

/// The peers of the status answer; [`Reason::PeersHidden`] when the node does not list them.
pub fn peers_of(status: &ApiNetworkStatus) -> Result<ApiPeers, Unknown> {
    let listed = status.peers.as_ref();
    let peers = listed.ok_or(Unknown::new(Source::Api, Reason::PeersHidden))?;
    let total_count = u32::try_from(peers.len()).unwrap_or(u32::MAX);
    Ok(ApiPeers {
        total_count,
        peers: peers.clone(),
    })
}

/// The tip as a block, from the status answer: its id and height, and its slot's second counted
/// from `epoch_ms` (the network epoch in milliseconds since 1970).
pub fn tip_of(status: &ApiNetworkStatus, epoch_ms: i64) -> ApiBlock {
    let seconds = status.tip_time_ms.saturating_sub(epoch_ms) / 1000;
    ApiBlock {
        id: status.tip_id.clone(),
        height: status.current_index,
        timestamp: u32::try_from(seconds).ok(),
        generator_public_key: None,
        name: None,
    }
}
