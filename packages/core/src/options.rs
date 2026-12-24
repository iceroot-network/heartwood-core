//! The components' options that the relay reads itself (the pool's, the database's, the
//! logger's and the blockchain's) and the parts of the peer-to-peer options that the environment and the command line
//! give, each read as the reference's option schema reads it over its defaults.
//!
//! The reference's defaults read some variables with `||`, so a variable that is set and not
//! empty stands in for the default as text, which the schema then converts or refuses. The entry's
//! options in `app.json` are merged over that, and over the command line's options, as the
//! reference merges a plugin's options.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use heartwood_blockchain::BlockchainOptions;
use heartwood_crypto::Hrp;
use heartwood_kernel::config::app::integer;
use heartwood_kernel::config::merge::deep_merge;
use heartwood_kernel::config::{Env, OptionsError};
use heartwood_logger::{Level, LoggerOptions};
use heartwood_p2p::P2pOptions;
use heartwood_pool::Options as PoolOptions;
use heartwood_primitives::Address;
use serde_json::{Map, Value};

/// The peer-to-peer package.
pub const P2P: &str = "heartwood-p2p";
/// The pool package.
pub const POOL: &str = "heartwood-pool";
/// The database package.
pub const DATABASE: &str = "heartwood-database";
/// The blockchain package.
pub const BLOCKCHAIN: &str = "heartwood-blockchain";
/// The logger package.
pub const LOGGER: &str = "heartwood-logger";
/// The API package.
pub const API: &str = "heartwood-api";

/// The indexer's package name in `app.json`.
pub const INDEXER: &str = "heartwood-indexer";

/// The variables the peer-to-peer defaults read, and the option each stands in for.
const P2P_VARIABLES: &[(&str, &str)] = &[
    ("HEARTWOOD_P2P_BAN_SECONDS", "server.banSeconds"),
    ("HEARTWOOD_P2P_HOST", "server.hostname"),
    ("HEARTWOOD_P2P_PORT", "server.port"),
    ("HEARTWOOD_P2P_MIN_NETWORK_REACH", "minimumNetworkReach"),
    ("HEARTWOOD_P2P_MAX_PEERS_SAME_SUBNET", "maxSameSubnetPeers"),
    (
        "HEARTWOOD_P2P_MAX_PEER_SEQUENTIAL_ERRORS",
        "maxPeerSequentialErrors",
    ),
    ("HEARTWOOD_P2P_RATE_LIMIT", "rateLimit"),
    (
        "HEARTWOOD_P2P_RATE_LIMIT_POST_TRANSACTIONS",
        "rateLimitPostTransactions",
    ),
];

/// The variables the pool's defaults read as numbers.
const POOL_VARIABLES: &[(&str, &str)] = &[
    (
        "HEARTWOOD_MAX_TRANSACTIONS_IN_POOL",
        "maxTransactionsInPool",
    ),
    (
        "HEARTWOOD_TRANSACTION_POOL_MAX_PER_SENDER",
        "maxTransactionsPerSender",
    ),
    (
        "HEARTWOOD_TRANSACTION_POOL_MAX_PER_REQUEST",
        "maxTransactionsPerRequest",
    ),
];

/// A component's options, read key by key (a key is a dotted path); a refusal names the package
/// and the key.
pub struct Reader<'a> {
    package: &'static str,
    value: &'a Value,
}

impl<'a> Reader<'a> {
    /// A reader of `package`'s options `value`.
    pub fn new(package: &'static str, value: &'a Value) -> Reader<'a> {
        Reader { package, value }
    }

    /// The value at `key`, if it is there.
    pub fn get(&self, key: &str) -> Option<&'a Value> {
        key.split('.')
            .try_fold(self.value, |value, part| value.get(part))
    }

    fn refuse(&self, key: &str, reason: &str) -> OptionsError {
        let (package, key, reason) = (self.package, key.to_owned(), reason.to_owned());
        OptionsError {
            package,
            key,
            reason,
        }
    }

    fn read<T>(
        &self,
        key: &str,
        reason: &str,
        read: impl Fn(&Value) -> Option<T>,
    ) -> Result<Option<T>, OptionsError> {
        let value = self
            .get(key)
            .map(|value| read(value).ok_or_else(|| self.refuse(key, reason)));
        value.transpose()
    }

    /// A whole number of at least `min` (`Joi.number().integer().min(min)`).
    pub fn integer(&self, key: &str, min: i64) -> Result<Option<u64>, OptionsError> {
        let whole =
            |value: &Value| integer(value, min, i64::MAX).and_then(|n| u64::try_from(n).ok());
        self.read(
            key,
            &format!("must be a whole number of at least {min}"),
            whole,
        )
    }

    /// A boolean, or `true` or `false` text in any case (`Joi.bool()`).
    pub fn boolean(&self, key: &str) -> Result<Option<bool>, OptionsError> {
        self.read(key, "must be a boolean", |value| match value {
            Value::String(text) => ["false", "true"]
                .iter()
                .position(|b| text.eq_ignore_ascii_case(b))
                .map(|b| b == 1),
            value => value.as_bool(),
        })
    }

    /// Non-empty text (`Joi.string()`).
    pub fn text(&self, key: &str) -> Result<Option<String>, OptionsError> {
        let text = |value: &Value| {
            value
                .as_str()
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
        };
        self.read(key, "must be text", text)
    }

    /// A list of non-empty text.
    pub fn texts(&self, key: &str) -> Result<Option<Vec<String>>, OptionsError> {
        let items = |value: &Value| -> Option<Vec<String>> {
            let text = |item: &Value| item.as_str().filter(|t| !t.is_empty()).map(str::to_owned);
            value.as_array()?.iter().map(text).collect()
        };
        self.read(key, "must be a list of text", items)
    }

    /// A list of IP addresses (the trusted proxies of the API and of the indexer), empty when
    /// `key` is not there.
    fn addresses(&self, key: &str) -> Result<Vec<IpAddr>, OptionsError> {
        let texts = self.texts(key)?.unwrap_or_default();
        let parse = |text: &String| {
            text.parse()
                .map_err(|_| self.refuse(key, "must list IP addresses"))
        };
        texts.iter().map(parse).collect()
    }

    /// A count of at least 1 and at most `most`, or `was` when `key` is not there.
    fn size(&self, key: &str, most: u64, was: usize) -> Result<usize, OptionsError> {
        match self.integer(key, 1)? {
            Some(given) if given <= most => {
                usize::try_from(given).map_err(|_| self.refuse(key, "is too large"))
            }
            Some(_) => Err(self.refuse(key, &format!("must be at most {most}"))),
            None => Ok(was),
        }
    }

    /// A time of 1 to 86,400 seconds, or `was` when `key` is not there.
    fn seconds(&self, key: &str, was: Duration) -> Result<Duration, OptionsError> {
        match self.integer(key, 1)? {
            Some(given) if given <= 86_400 => Ok(Duration::from_secs(given)),
            Some(_) => Err(self.refuse(key, "must be at most 86400 (a day)")),
            None => Ok(was),
        }
    }

    /// The address `host_key` and `port_key` name: the host defaults to loopback and the port to
    /// `default_port`; with none, `missing` says why the port is needed.
    fn listen(
        &self,
        (host_key, port_key): (&str, &str),
        default_port: Option<u16>,
        missing: &str,
    ) -> Result<SocketAddr, OptionsError> {
        let host = self.text(host_key)?;
        let host: IpAddr = host
            .as_deref()
            .unwrap_or("127.0.0.1")
            .parse()
            .map_err(|_| self.refuse(host_key, "must be an IP address"))?;
        let port = match self.integer(port_key, 1)? {
            Some(port) => {
                u16::try_from(port).map_err(|_| self.refuse(port_key, "must be at most 65535"))?
            }
            None => default_port.ok_or_else(|| self.refuse(port_key, missing))?,
        };
        Ok(SocketAddr::new(host, port))
    }

    /// Refuse a value at `key` that is not an object.
    pub fn object(&self, key: &str) -> Result<(), OptionsError> {
        self.read(key, "must be an object", |value| {
            value.as_object().map(|_| ())
        })
        .map(|_| ())
    }
}

/// The variables of `env` among `variables` that are set and not empty, each as text at its
/// option's key path.
fn from_env(env: &Env, variables: &[(&str, &str)]) -> Value {
    let mut options = Value::Object(Map::new());
    for (variable, path) in variables {
        let Some(text) = env.get(variable).filter(|text| !text.is_empty()) else {
            continue;
        };
        let mut at = &mut options;
        for part in path.split('.') {
            let Value::Object(map) = at else { break };
            at = map.entry(part).or_insert_with(|| Value::Object(Map::new()));
        }
        *at = Value::String(text.to_owned());
    }
    options
}

/// The peer-to-peer options: `entry` (the entry's options over the command line's) over the
/// variables of `env`; the node's version, seeds and sources are the caller's to set.
pub fn p2p(entry: &Value, env: &Env) -> Result<P2pOptions, OptionsError> {
    let value = deep_merge(&from_env(env, P2P_VARIABLES), entry);
    let mut options = P2pOptions::from_json(&value).map_err(|error| OptionsError {
        package: P2P,
        key: error.key,
        reason: error.reason,
    })?;
    options.allow_private_ip_ranges = env.is_set("HEARTWOOD_P2P_ALLOW_PRIVATE_IP_RANGES");
    // No floor named by the operator: this node's own, not the earlier node's.
    if value.get("minimumVersions").is_none() {
        options.minimum_versions = own_version_floor(crate::VERSION).into_iter().collect();
    }
    Ok(options)
}

/// The version floor a node of `version` puts on its peers when neither the milestones nor the
/// operator name one. The 0.2 series keeps compatibility with 0.1.0 during the
/// rolling upgrade on development chains without an initial floor. The coordinated
/// milestone takes precedence as soon as the node reaches its height.
pub fn own_version_floor(version: &str) -> Option<String> {
    let mut numbers = version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty());
    let major: u16 = numbers.next()?.parse().ok()?;
    let minor: u16 = numbers.next()?.parse().ok()?;
    let minor = if (major, minor) == (0, 2) { 1 } else { minor };
    Some(format!(">={major}.{minor}.0"))
}

/// The pool's options for a node whose data directory is `data`, on `cpus` processors.
pub fn pool(
    entry: &Value,
    env: &Env,
    data: &Path,
    cpus: usize,
    hrp: Hrp,
) -> Result<PoolOptions, OptionsError> {
    let value = deep_merge(&from_env(env, POOL_VARIABLES), entry);
    let read = Reader::new(POOL, &value);
    let mut o = PoolOptions::defaults(data, cpus);
    let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    o.enabled = read.boolean("enabled")?.unwrap_or(o.enabled);
    o.storage = read.text("storage")?.map_or(o.storage, PathBuf::from);
    o.max_transactions_in_pool = read
        .integer("maxTransactionsInPool", 1)?
        .map_or(o.max_transactions_in_pool, size);
    o.max_transactions_per_sender = read
        .integer("maxTransactionsPerSender", 1)?
        .map_or(o.max_transactions_per_sender, size);
    o.max_transactions_per_request = read
        .integer("maxTransactionsPerRequest", 1)?
        .map_or(o.max_transactions_per_request, size);
    if let Some(senders) = read.texts("allowedSenders")? {
        // A text that is no address can match no sender.
        o.allowed_senders = senders
            .iter()
            .filter_map(|sender| Address::parse(sender, hrp).ok())
            .map(|address| *address.as_bytes())
            .collect();
    }
    let age = read.integer("maxTransactionAge", 1)?;
    o.max_transaction_age = age.map_or(o.max_transaction_age, |n| {
        u32::try_from(n).unwrap_or(u32::MAX)
    });
    read.object("workerPool")?;
    o.worker_count = read
        .integer("workerPool.workerCount", 1)?
        .map_or(o.worker_count, size);
    Ok(o)
}

/// The database's options, checked as the reference's schema checks the keys they give; its
/// `apiConnectionTimeout` in milliseconds. The connection's options are the reference's store's
/// and mean nothing to this one's, and its user name, which the reference takes from `USER`, is
/// not required.
pub fn database(entry: &Value) -> Result<u64, OptionsError> {
    let read = Reader::new(DATABASE, entry);
    let timeout = read.integer("apiConnectionTimeout", 1)?.unwrap_or(3_000);
    for key in ["connection", "connection.extra"] {
        read.object(key)?;
    }
    for key in ["database", "entityPrefix", "type", "username", "extra.host"] {
        read.text(&format!("connection.{key}"))?;
    }
    for key in ["connection.logging", "connection.synchronise"] {
        read.boolean(key)?;
    }
    Ok(timeout)
}

/// The blockchain's options over its defaults: `databaseRollback` an object whose
/// `maxBlockRewind` and `steps` are whole numbers of at least 1, `networkStart` a boolean, any
/// other key allowed without a check. `missedBlocksLookback` has no rule in the reference's schema
/// and no reader before the productivity tables; a value that is not a whole number keeps the
/// default. A rewind bound above 2^32 - 1 is refused (the reference takes one up to 2^53 - 1).
/// `snapshot rollback` reads `maxBlockRewind`; `steps` is accepted and checked, not read: a
/// rollback is one transaction.
pub fn blockchain(entry: &Value) -> Result<BlockchainOptions, OptionsError> {
    let (read, mut options) = (Reader::new(BLOCKCHAIN, entry), BlockchainOptions::default());
    read.object("databaseRollback")?;
    let bounds = &mut options.database_rollback;
    for (key, field) in [
        (
            "databaseRollback.maxBlockRewind",
            &mut bounds.max_block_rewind,
        ),
        ("databaseRollback.steps", &mut bounds.steps),
    ] {
        if let Some(given) = read.integer(key, 1)? {
            let refused = |_| read.refuse(key, "must be at most 4294967295");
            *field = u32::try_from(given).map_err(refused)?;
        }
    }
    options.network_start = read.boolean("networkStart")?.unwrap_or(false);
    let lookback = read.get("missedBlocksLookback").and_then(Value::as_u64);
    options.missed_blocks_lookback = lookback.unwrap_or(options.missed_blocks_lookback);
    Ok(options)
}

/// The indexer's HTTP server options over their defaults, or none when the server is turned off:
///
/// - `server.http.enabled` (default on), `server.http.host` (default `127.0.0.1`) and
///   `server.http.port` (default: the network's indexer port, which a network without ports
///   leaves to the operator, `default_port`);
/// - `options.edge.maxConnections`, `.maxInFlight` (the requests that read the index at once),
///   `.maxStreams` (the event streams open at once), `.idleSeconds` and `.bodySeconds`;
/// - `options.clients.maxConnections`, `.maxStreams` and `.maxInFlight` (what one client may hold of
///   those places), `.trustLoopback` (default off: loopback peers are counted as clients) and
///   `.trustedProxies` (addresses whose `X-Forwarded-For` names the client, read as the API's
///   `plugins.trustedProxies`).
///
/// The indexer has no rate limit and no HTTPS of its own: it is put behind the operator's edge
/// when it is open to others.
pub fn indexer(
    entry: &Value,
    default_port: Option<u16>,
) -> Result<Option<heartwood_indexer::server::ServerConfig>, OptionsError> {
    let read = Reader::new(INDEXER, entry);
    for key in [
        "server",
        "server.http",
        "options",
        "options.edge",
        "options.clients",
    ] {
        read.object(key)?;
    }
    if !read.boolean("server.http.enabled")?.unwrap_or(true) {
        return Ok(None);
    }
    let address = read.listen(
        ("server.http.host", "server.http.port"),
        default_port,
        "is needed: the network states no indexer port",
    )?;
    let mut config = heartwood_indexer::server::ServerConfig::new(address);
    config.max_connections = read.size(
        "options.edge.maxConnections",
        1_000_000,
        config.max_connections,
    )?;
    config.max_in_flight = read.size("options.edge.maxInFlight", 100_000, config.max_in_flight)?;
    config.max_streams = read.size("options.edge.maxStreams", 100_000, config.max_streams)?;
    config.idle_timeout = read.seconds("options.edge.idleSeconds", config.idle_timeout)?;
    config.body_timeout = read.seconds("options.edge.bodySeconds", config.body_timeout)?;
    let clients = &mut config.clients;
    clients.connections = read.size(
        "options.clients.maxConnections",
        1_000_000,
        clients.connections,
    )?;
    clients.streams = read.size("options.clients.maxStreams", 100_000, clients.streams)?;
    clients.requests = read.size("options.clients.maxInFlight", 100_000, clients.requests)?;
    clients.trusted_proxies = read.addresses("options.clients.trustedProxies")?;
    // Behind a proxy on the machine every client is a loopback peer: they are counted unless the
    // operator says loopback peers are trusted.
    if !read
        .boolean("options.clients.trustLoopback")?
        .unwrap_or(false)
    {
        clients.exempt.clear();
    }
    Ok(Some(config))
}

/// The node API's options over their defaults, or none when the API is turned off.
///
/// - `server.http.enabled` (default on), `server.http.host` (default `127.0.0.1`: an operator who
///   serves the API to others says so) and `server.http.port` (default: the network's API port,
///   which a network without ports leaves to the operator, `default_port`);
/// - `server.https.enabled`: true is refused (the relay serves plain HTTP behind an edge);
/// - `plugins.rateLimit.enabled`, `.requests` and `.windowSeconds`;
/// - `plugins.trustedProxies`: addresses whose `X-Forwarded-For` names the client;
/// - `options.disclosePeers`: whether `/network/status` lists the peers;
/// - `options.edge.maxConnections`, `.maxInFlight`, `.idleSeconds` and `.bodySeconds`: the relay's
///   own bounds on connections, on requests that read the node at once, on a connection that
///   makes no progress and on a body that is slow to arrive (the defaults are `EdgeLimits`').
pub fn api(
    entry: &Value,
    default_port: Option<u16>,
) -> Result<Option<heartwood_api::ApiConfig>, OptionsError> {
    let read = Reader::new(API, entry);
    for key in [
        "server",
        "server.http",
        "server.https",
        "plugins",
        "plugins.rateLimit",
        "options",
        "options.edge",
    ] {
        read.object(key)?;
    }
    if !read.boolean("server.http.enabled")?.unwrap_or(true) {
        return Ok(None);
    }
    let address = read.listen(
        ("server.http.host", "server.http.port"),
        default_port,
        "is needed: the network states no API port",
    )?;
    if read.boolean("server.https.enabled")?.unwrap_or(false) {
        return Err(read.refuse(
            "server.https.enabled",
            "is not supported: the relay serves plain HTTP, put an edge in front for HTTPS",
        ));
    }
    let mut config = heartwood_api::ApiConfig::new(address);
    let limit = &mut config.rate_limit;
    limit.enabled = read
        .boolean("plugins.rateLimit.enabled")?
        .unwrap_or(limit.enabled);
    let whole = |key: &str, min: i64, was: u32| -> Result<u32, OptionsError> {
        match read.integer(key, min)? {
            Some(given) => u32::try_from(given).map_err(|_| read.refuse(key, "is too large")),
            None => Ok(was),
        }
    };
    limit.requests = whole("plugins.rateLimit.requests", 1, limit.requests)?;
    limit.window_seconds = whole("plugins.rateLimit.windowSeconds", 1, limit.window_seconds)?;
    config.trusted_proxies = read.addresses("plugins.trustedProxies")?;
    config.disclose_peers = read
        .boolean("options.disclosePeers")?
        .unwrap_or(config.disclose_peers);
    let edge = &mut config.limits;
    edge.max_connections = read.size(
        "options.edge.maxConnections",
        1_000_000,
        edge.max_connections,
    )?;
    edge.max_in_flight = read.size("options.edge.maxInFlight", 100_000, edge.max_in_flight)?;
    edge.idle_timeout = read.seconds("options.edge.idleSeconds", edge.idle_timeout)?;
    edge.body_timeout = read.seconds("options.edge.bodySeconds", edge.body_timeout)?;
    Ok(Some(config))
}

/// The logger's options: its levels (`HEARTWOOD_LOG_LEVEL`, `HEARTWOOD_LOG_LEVEL_FILE`, `info` and `debug`
/// by default, by the reference's level names; text that names no level turns that output off,
/// as the reference makes an output only for a level it knows) and whether emoji codes become
/// emoji. `fileRotator.maxLiveBytes` (default 25 MiB, 0 for none) is the size at which the live
/// file rotates.
pub fn logger(entry: &Value, env: &Env) -> Result<LoggerOptions, OptionsError> {
    let variables = [
        ("HEARTWOOD_LOG_LEVEL", "levels.console"),
        ("HEARTWOOD_LOG_LEVEL_FILE", "levels.file"),
    ];
    let value = deep_merge(&from_env(env, &variables), entry);
    let read = Reader::new(LOGGER, &value);
    let level = |key: &str, default: Level| match read.text(key)? {
        Some(name) => Ok(Level::from_name(&name)),
        None => Ok(Some(default)),
    };
    // The reference reads `emojify` as JavaScript's truthiness.
    let falsy = |value: &Value| {
        matches!(value, Value::Null | Value::Bool(false)) || *value == 0 || value == ""
    };
    read.object("fileRotator")?;
    let max_live = read.integer("fileRotator.maxLiveBytes", 0)?;
    Ok(LoggerOptions {
        max_live_bytes: max_live.unwrap_or(LoggerOptions::default().max_live_bytes),
        console: level("levels.console", Level::Info)?,
        file: level("levels.file", Level::Debug)?,
        emojify: read.get("emojify").is_none_or(|value| !falsy(value)),
        ..LoggerOptions::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_api_listens_on_loopback_at_the_networks_port_unless_the_operator_says_otherwise() {
        let given = api(&json!({}), Some(4003)).unwrap().unwrap();
        assert_eq!(given.address, "127.0.0.1:4003".parse().unwrap());
        assert!(!given.https && given.rate_limit.enabled && !given.disclose_peers);
        assert_eq!(given.limits, heartwood_api::EdgeLimits::default());
        // A network that states no port leaves the port to the operator.
        let error = api(&json!({}), None).unwrap_err();
        assert_eq!(error.key, "server.http.port");
        let set = api(
            &json!({"server": {"http": {"host": "0.0.0.0", "port": 8080}}}),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(set.address, "0.0.0.0:8080".parse().unwrap());
        // Turned off: no API.
        assert!(
            api(&json!({"server": {"http": {"enabled": false}}}), Some(1))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn the_indexer_counts_loopback_peers_as_clients_unless_the_operator_trusts_them() {
        let clients = |entry: serde_json::Value| indexer(&entry, Some(1)).unwrap().unwrap().clients;
        let given = clients(json!({}));
        assert_eq!(
            (given.connections, given.streams, given.requests),
            (64, 8, 3)
        );
        assert!(
            given.exempt.is_empty(),
            "behind a proxy every client is loopback"
        );
        let trusted = clients(json!({"options": {"clients": {"trustLoopback": true}}}));
        assert!(trusted.exempt.contains(&"127.0.0.1".parse().unwrap()));
        assert!(trusted.exempt.contains(&"::1".parse().unwrap()));
        let set = clients(json!({"options": {"clients": {
            "maxConnections": 5, "maxStreams": 2, "maxInFlight": 1}}}));
        assert_eq!((set.connections, set.streams, set.requests), (5, 2, 1));
        let refused = indexer(
            &json!({"options": {"clients": {"maxInFlight": 0}}}),
            Some(1),
        );
        assert_eq!(refused.unwrap_err().key, "options.clients.maxInFlight");
        // The trusted proxies are read as the API's: IP addresses, either form of IPv4.
        assert!(given.trusted_proxies.is_empty());
        let listed = clients(json!({"options": {"clients": {
            "trustedProxies": ["127.0.0.1", "::ffff:10.0.0.1", "::1"]}}}));
        assert_eq!(listed.trusted_proxies.len(), 3);
        let refused = indexer(
            &json!({"options": {"clients": {"trustedProxies": ["nowhere"]}}}),
            Some(1),
        );
        assert_eq!(refused.unwrap_err().key, "options.clients.trustedProxies");
    }

    #[test]
    fn the_indexers_server_listens_on_loopback_at_the_networks_port_and_reads_its_edge_options() {
        let given = indexer(&json!({}), Some(27670)).unwrap().unwrap();
        assert_eq!(given.address, "127.0.0.1:27670".parse().unwrap());
        assert_eq!(given.max_streams, 64);
        assert_eq!(
            indexer(&json!({}), None).unwrap_err().key,
            "server.http.port"
        );
        let set = indexer(
            &json!({
                "server": {"http": {"host": "10.0.0.2", "port": 9000}},
                "options": {"edge": {"maxConnections": 5, "maxInFlight": 2, "maxStreams": 3,
                                     "idleSeconds": 8, "bodySeconds": 4}},
            }),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(set.address, "10.0.0.2:9000".parse().unwrap());
        assert_eq!(
            (set.max_connections, set.max_in_flight, set.max_streams),
            (5, 2, 3)
        );
        assert_eq!(
            (set.idle_timeout.as_secs(), set.body_timeout.as_secs()),
            (8, 4)
        );
        assert!(
            indexer(&json!({"server": {"http": {"enabled": false}}}), Some(1))
                .unwrap()
                .is_none()
        );
        let error = indexer(&json!({"options": {"edge": {"maxStreams": 0}}}), Some(1)).unwrap_err();
        assert_eq!(error.key, "options.edge.maxStreams");
    }

    #[test]
    fn the_edge_limits_and_the_other_api_options_are_read_and_checked() {
        let options = json!({
            "server": {"http": {"port": 4003}},
            "plugins": {
                "rateLimit": {"enabled": false, "requests": 10, "windowSeconds": 5},
                "trustedProxies": ["10.0.0.1", "::1"],
            },
            "options": {
                "disclosePeers": true,
                "edge": {"maxConnections": 7, "maxInFlight": 3, "idleSeconds": 9, "bodySeconds": 4},
            },
        });
        let read = api(&options, None).unwrap().unwrap();
        assert!(read.disclose_peers && !read.rate_limit.enabled);
        assert_eq!(
            (read.rate_limit.requests, read.rate_limit.window_seconds),
            (10, 5)
        );
        assert_eq!(read.trusted_proxies.len(), 2);
        assert_eq!(read.limits.max_connections, 7);
        assert_eq!(read.limits.max_in_flight, 3);
        assert_eq!(read.limits.idle_timeout, std::time::Duration::from_secs(9));
        assert_eq!(read.limits.body_timeout, std::time::Duration::from_secs(4));
        // Ordinary refusals of ordinary mistakes, each naming its key.
        for (bad, key) in [
            (
                json!({"server": {"http": {"port": 70000}}}),
                "server.http.port",
            ),
            (json!({"server": {"http": {"port": 0}}}), "server.http.port"),
            (
                json!({"server": {"http": {"host": "not an address"}}}),
                "server.http.host",
            ),
            (
                json!({"options": {"edge": {"maxInFlight": 0}}}),
                "options.edge.maxInFlight",
            ),
            (
                json!({"plugins": {"trustedProxies": ["nowhere"]}}),
                "plugins.trustedProxies",
            ),
            (
                json!({"server": {"https": {"enabled": true}}}),
                "server.https.enabled",
            ),
            (
                json!({"options": {"edge": {"idleSeconds": 18446744073709551615_u64}}}),
                "options.edge.idleSeconds",
            ),
            (
                json!({"options": {"edge": {"bodySeconds": 90000}}}),
                "options.edge.bodySeconds",
            ),
            (
                json!({"options": {"edge": {"maxConnections": 5000000}}}),
                "options.edge.maxConnections",
            ),
        ] {
            let Err(error) = api(&bad, Some(4003)) else {
                panic!("{bad} is accepted");
            };
            assert_eq!(error.key, key, "{bad}");
        }
    }

    #[test]
    fn the_default_floor_allows_a_rolling_upgrade_to_the_election_release() {
        assert_eq!(own_version_floor("0.2.0").as_deref(), Some(">=0.1.0"));
        assert_eq!(own_version_floor("0.2.1").as_deref(), Some(">=0.1.0"));
        assert_eq!(own_version_floor("0.1.0").as_deref(), Some(">=0.1.0"));
        // A node of v0.1.0-testnet.1 reported 4.3.1-heartwood.0.1.0 and floored at >=4.3.0.
        assert_eq!(
            own_version_floor("4.3.1-heartwood.0.1.0").as_deref(),
            Some(">=4.3.0")
        );
        assert_eq!(own_version_floor("0.10.7").as_deref(), Some(">=0.10.0"));
        assert_eq!(own_version_floor("heartwood"), None);
    }

    #[test]
    fn the_own_floor_admits_this_node_and_a_testnet_1_node_of_its_release() {
        use heartwood_crypto::{Hrp, Milestones};
        use heartwood_p2p::utils::is_valid_version::is_valid_version;
        let text = json!({"milestones": [{"height": 1, "activeValidators": 1, "blockTime": 8}]});
        let milestones = Milestones::load(&text.to_string(), Hrp::Tice).unwrap();
        let floor: Vec<String> = own_version_floor(crate::VERSION).into_iter().collect();
        assert_eq!(crate::VERSION, env!("CARGO_PKG_VERSION"));
        let earlier = format!("4.3.1-heartwood.{}", env!("CARGO_PKG_VERSION"));
        for version in ["0.1.0", crate::VERSION, earlier.as_str()] {
            let valid = is_valid_version(Some(version), milestones.at(1), &floor, "devnet");
            assert!(valid, "{version} under {floor:?}");
        }
    }

    #[test]
    fn the_finality_conflict_period_has_no_environment_name() {
        let key = "finalityConflictDisconnectSeconds";
        assert!(P2P_VARIABLES.iter().all(|(_, option)| *option != key));
        let read = p2p(&json!({ key: 60 }), &Env::default()).unwrap();
        assert_eq!(read.finality_conflict_disconnect.as_secs(), 60);
        let default = p2p(&json!({}), &Env::default()).unwrap();
        assert_eq!(default.finality_conflict_disconnect.as_secs(), 600);
    }

    #[test]
    fn the_p2p_floor_is_the_nodes_own_unless_the_operator_names_one() {
        let env = Env::default();
        let unnamed = p2p(&json!({}), &env).unwrap();
        let own: Vec<String> = own_version_floor(crate::VERSION).into_iter().collect();
        assert_eq!(unnamed.minimum_versions, own);
        assert_eq!(own_version_floor("0.1.0"), Some(">=0.1.0".to_owned()));
        let named = p2p(&json!({"minimumVersions": [">=4.4.0"]}), &env).unwrap();
        assert_eq!(named.minimum_versions, vec![">=4.4.0".to_owned()]);
    }
}
