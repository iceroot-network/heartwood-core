//! The p2p options, with the reference's defaults, and the node's own facts the client needs: its
//! version, its seeds and peer sources. The server's options are among them (its address, its
//! bans, the forger's addresses and a devnet node's addressing).
//!
//! [`P2pOptions::default`] is the reference's defaults without any environment variable; the
//! node's configuration fills the options from `app.json`, the environment and `peers.json`.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use heartwood_kernel::config::names::replacement_for_option;
use heartwood_p2p_wire::replies::PeerAddress;
use serde_json::Value;

use crate::devnet::Addressing;
use crate::errors::OptionsError;
use crate::hidden::HiddenEntry;
use crate::sentry::Role;
use crate::utils::is_valid_peer;

/// A peer the operator pinned to a node id (`pinnedPeers`): the node at `ip` must prove that it
/// holds the key whose id is `node_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedPeer {
    /// The peer's address.
    pub ip: IpAddr,
    /// The node id: 64 lowercase hexadecimal digits.
    pub node_id: String,
}

impl PinnedPeer {
    /// The pin written `<ip>@<node id>`, `<ipv4>:<port>@<node id>` or `[<ipv6>]:<port>@<node id>`.
    /// The port may be given so that an entry reads like one of `peers.json`; it is not part of
    /// the pin, because the node keeps one peer per address, but it must be a port number. The id
    /// is 64 lowercase hexadecimal digits, as `heartwood config node-key` prints it.
    pub fn parse(text: &str) -> Option<PinnedPeer> {
        let (host, node_id) = text.split_once('@')?;
        let is_id = node_id.len() == 64
            && node_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let ip = match host.strip_prefix('[') {
            Some(rest) => {
                let (ip, port) = rest.split_once("]:")?;
                port.parse::<u16>().ok().filter(|port| *port != 0)?;
                ip.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)?
            }
            None => match host.split_once(':') {
                Some((ip, port)) if !port.contains(':') => {
                    port.parse::<u16>().ok().filter(|port| *port != 0)?;
                    ip.parse::<Ipv4Addr>().ok().map(IpAddr::V4)?
                }
                _ => host.parse().ok()?,
            },
        };
        is_id.then(|| PinnedPeer {
            ip: ip.to_canonical(),
            node_id: node_id.to_owned(),
        })
    }
}

/// The p2p options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pOptions {
    /// The node's version, which every request's headers carry.
    pub version: String,
    /// `server.port` (`HEARTWOOD_P2P_PORT`): the port every request's headers carry; 4002.
    pub port: u16,
    /// `server.hostname` (`HEARTWOOD_P2P_HOST`): the address the server listens on; `0.0.0.0`.
    pub host: IpAddr,
    /// `pinnedPeers`: the nodes the operator expects at given addresses, each written
    /// `<ip>@<node id>` (see [`PinnedPeer::parse`]); none. An address with a pin must present the
    /// key of that node id, in both directions, and a connection that does not is refused before
    /// any message is sent.
    pub pinned_peers: Vec<PinnedPeer>,
    /// `hiddenPeers`: the peers this relay never names in its getPeers answers, each an address,
    /// an address with a prefix length (`10.0.0.0/8`), or a node id (64 lowercase hexadecimal
    /// digits); none. A peer is hidden when its address is in a listed network or the key its
    /// last TLS handshake verified has a listed id (see [`crate::hidden`]).
    pub hidden_peers: Vec<HiddenEntry>,
    /// `relayRole`: `public`, `private` or `sentry` (see [`crate::sentry`]); `public`. A private
    /// relay dials and admits its `sentries` only.
    pub relay_role: Role,
    /// `sentries`: a private relay's sentries, each an address, an address with a prefix length
    /// or a node id, as `hiddenPeers` writes them; none. Only a private relay has them, and it
    /// needs at least one.
    pub sentries: Vec<HiddenEntry>,
    /// `server.banSeconds` (`HEARTWOOD_P2P_BAN_SECONDS`): how long the server bans an address; 10.
    pub ban_seconds: u32,
    /// `remoteAccess`: the forger's addresses, as configured (an entry may carry a prefix
    /// length, which the schema accepts); `127.0.0.1`, `::ffff:127.0.0.1` and `::1`.
    pub remote_access: Vec<String>,
    /// `minimumValidatorReach`, which the schema does not name: the fewest active validators the
    /// peers must carry for a network state other than `BelowMinimumValidators`; half the active
    /// validators plus one when absent.
    pub minimum_validator_reach: Option<u32>,
    /// `devnet` (feature `devnet`): how a devnet node takes its address; off.
    pub addressing: Addressing,
    /// `devnet.denyFile` (feature `devnet`): the deny file that partitions a devnet; none.
    #[cfg(feature = "devnet")]
    pub deny_file: Option<std::path::PathBuf>,
    /// `devnet.frozen` (feature `devnet`): a test relay that downloads no block, tip, transaction
    /// or peer list from any peer and takes no posted block or transaction, so that it serves its
    /// store as it is; false. Without the feature the field does not exist and the `devnet` block
    /// is an unknown key, which the reader allows and ignores.
    #[cfg(feature = "devnet")]
    pub frozen: bool,
    /// `minimumVersions`: the version ranges a peer must satisfy when the milestone names none;
    /// `^3.2` and `^3.2.0-next.0`.
    pub minimum_versions: Vec<String>,
    /// `minimumNetworkReach` (`HEARTWOOD_P2P_MIN_NETWORK_REACH`): the peers below which the node
    /// re-seeds and discovers more often; 20.
    pub minimum_network_reach: usize,
    /// `verifyTimeout`: the time a new peer's ping may take, and a full cleanse's ping; 60 s.
    pub verify_timeout: Duration,
    /// `getBlocksTimeout`: the timeout of a getBlocks without its own; 30 s.
    pub get_blocks_timeout: Duration,
    /// `maxSameSubnetPeers` (`HEARTWOOD_P2P_MAX_PEERS_SAME_SUBNET`): the most peers of one /24, seeds
    /// aside; 256.
    pub max_same_subnet_peers: usize,
    /// `maxPeersPerSubnet`: the most peers of one /24 (IPv4) or /48 (IPv6) the node takes on a
    /// caller's or a peer list's word, seeds aside; 16. The lower of this and `maxSameSubnetPeers`
    /// holds, so that one block of addresses cannot be most of the 1,000 peers the node keeps. A
    /// devnet whose nodes share a block lists them as seeds, which no cap holds.
    pub max_peers_per_subnet: usize,
    /// `maxSubnetConnections`: the most inbound sockets open or opening at once from one /24
    /// (IPv4) or /48 (IPv6); 256. The forger's addresses are counted in it and never refused by it.
    pub max_subnet_connections: usize,
    /// `maxSubnetHandshakes`: the most inbound sockets from one /24 or /48 that are still in
    /// their handshake (TLS and HTTP upgrade) at once; 32. A flood from one block of addresses
    /// holds this many handshakes, and the signatures they cost, and no more.
    pub max_subnet_handshakes: usize,
    /// `maxAddressConnections`: the most inbound sockets open or opening from one address at
    /// once, a forger's addresses excepted; 8. The reference held one socket per address; a
    /// node id has one session now, and several nodes may share an address.
    pub max_address_connections: usize,
    /// `maxInboundConnections`: the most inbound sockets open or opening at once from all
    /// addresses together, the forger's addresses counted and never refused; 512. A node holds
    /// one file descriptor, one TLS state and its buffers per socket, so this bounds them whatever
    /// the number of subnets the callers come from.
    pub max_inbound_connections: usize,
    /// `reservedInboundConnections`: the part of `maxInboundConnections` that only the addresses
    /// of known peers may use, so that strangers cannot hold every socket; 128. Below
    /// `maxInboundConnections`.
    pub reserved_inbound_connections: usize,
    /// `idleAfterHelloSeconds`: how long an inbound session may make no request after its hello
    /// before the node closes it, whatever pings it answers; 60 s, 1 to 86,400 s. The forger's
    /// links are never closed by it. A session that closes this way is scored as one that made no
    /// endpoint request.
    pub idle_after_hello: Duration,
    /// `maxPeerSequentialErrors` (`HEARTWOOD_P2P_MAX_PEER_SEQUENTIAL_ERRORS`): the failed requests in
    /// a row after which a peer is disconnected and forgotten; 3.
    pub max_peer_sequential_errors: u32,
    /// `finalityConflictDisconnectSeconds`: how long a peer whose chain conflicts with the node's
    /// finality stays disconnected, by its node id only, once its fetch has been answered for a
    /// minute (`docs/finality.md` section 7, Conflicting peers; [`crate::conflict`]); 600 s, 1 to
    /// 86,400 s. It has no environment name.
    pub finality_conflict_disconnect: Duration,
    /// `whitelist`: the addresses a peer must match (the kernel's globs, or addresses kept in the
    /// text a peer's address is compared in); `*`.
    pub whitelist: Vec<String>,
    /// `blacklist`: the addresses a peer must not match, read as `whitelist`; none.
    pub blacklist: Vec<String>,
    /// What the options hold to no effect, for the start's warnings: the entries of `whitelist` and
    /// `blacklist` that match no peer.
    pub warnings: Vec<String>,
    /// `rateLimit` (`HEARTWOOD_P2P_RATE_LIMIT`): the requests per second to one peer; 100.
    pub rate_limit: u32,
    /// `rateLimitPostTransactions` (`HEARTWOOD_P2P_RATE_LIMIT_POST_TRANSACTIONS`): the postTransactions
    /// per second to one peer; 25.
    pub rate_limit_post_transactions: u32,
    /// `disableDiscovery`: no candidate is accepted, and no discovery runs.
    pub disable_discovery: bool,
    /// `skipDiscovery`: no discovery at boot.
    pub skip_discovery: bool,
    /// `ignoreMinimumNetworkReach`: the minimum number of peers always counts as reached.
    pub ignore_minimum_network_reach: bool,
    /// `networkStart`: the node starts a new network (a cold start).
    pub network_start: bool,
    /// `HEARTWOOD_P2P_ALLOW_PRIVATE_IP_RANGES` set to any non-empty value: private, link-local and
    /// unique-local addresses are valid peers.
    pub allow_private_ip_ranges: bool,
    /// The pool's `maxTransactionsPerRequest`, which the server takes from a peer when it is above
    /// [`POST_BATCH`]; 40. Transactions are broadcast in batches of [`POST_BATCH`].
    pub max_transactions_per_request: usize,
    /// The seeds of `peers.json`'s `list`.
    pub seeds: Vec<PeerAddress>,
    /// The single relay whose verified status the indexer needs between peer checks.
    /// Set only by the indexer at startup.
    pub indexer_relay: Option<IpAddr>,
    /// `peers.json`'s `sources`: plain HTTP URLs (a path starting with `/`, which `peers.json`
    /// refuses, is read as a local file; see [`crate::seeds`]).
    pub sources: Vec<String>,
}

impl Default for P2pOptions {
    fn default() -> P2pOptions {
        P2pOptions {
            version: String::new(),
            port: 4002,
            host: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            pinned_peers: Vec::new(),
            hidden_peers: Vec::new(),
            relay_role: Role::Public,
            sentries: Vec::new(),
            ban_seconds: 10,
            remote_access: ["127.0.0.1", "::ffff:127.0.0.1", "::1"]
                .map(str::to_owned)
                .to_vec(),
            minimum_validator_reach: None,
            addressing: Addressing::Off,
            #[cfg(feature = "devnet")]
            deny_file: None,
            #[cfg(feature = "devnet")]
            frozen: false,
            minimum_versions: vec!["^3.2".to_owned(), "^3.2.0-next.0".to_owned()],
            minimum_network_reach: 20,
            verify_timeout: Duration::from_secs(60),
            get_blocks_timeout: Duration::from_secs(30),
            max_same_subnet_peers: 256,
            max_peers_per_subnet: 16,
            max_subnet_connections: 256,
            max_subnet_handshakes: 32,
            max_address_connections: 8,
            max_inbound_connections: 512,
            reserved_inbound_connections: 128,
            idle_after_hello: Duration::from_secs(60),
            max_peer_sequential_errors: 3,
            finality_conflict_disconnect: Duration::from_secs(600),
            whitelist: vec!["*".to_owned()],
            blacklist: Vec::new(),
            warnings: Vec::new(),
            rate_limit: 100,
            rate_limit_post_transactions: 25,
            disable_discovery: false,
            skip_discovery: false,
            ignore_minimum_network_reach: false,
            network_start: false,
            allow_private_ip_ranges: false,
            max_transactions_per_request: 40,
            seeds: Vec::new(),
            indexer_relay: None,
            sources: Vec::new(),
        }
    }
}

impl P2pOptions {
    /// The options of the p2p package's entry in `app.json`, over [`P2pOptions::default`], coerced
    /// as the reference's option schema coerces them (a number from numeric text, a boolean from
    /// `true` or `false` text, arrays replaced whole). The node's version, seeds and sources are
    /// not options and keep their defaults.
    ///
    /// Every key the schema names is checked when present, those the node does not use too
    /// (`server.logLevel`, `dns`, `ntp`); other keys are allowed, as the schema allows them. The
    /// server cannot listen on an address with a prefix length, which the schema accepts, so
    /// `server.hostname` is refused with one. A key that is the earlier name of an option
    /// (`names::OLD_OPTIONS`) is refused with the name to use; nothing answers to it as an alias.
    /// With the `devnet` feature, the `devnet` key gives a devnet node's addressing.
    pub fn from_json(options: &Value) -> Result<P2pOptions, OptionsError> {
        if !options.is_object() {
            return Err(invalid("options", "must be an object"));
        }
        let old = options.as_object().into_iter().flat_map(|map| map.keys());
        if let Some(renamed) = old.filter_map(|key| replacement_for_option(key)).next() {
            return Err(invalid(&renamed.old, &renamed.to_string()));
        }
        let get = |path: &str| {
            path.split('.')
                .try_fold(options, |value, key| value.get(key))
        };
        let int = |path: &str, min: u64| get(path).map(|v| integer(v, path, min)).transpose();
        let list = |key: &str| get(key).map(|v| strings(v, key)).transpose();
        let flag = |key: &str| get(key).map(|v| boolean(v, key)).transpose();
        let entries = |key: &str| {
            list(key)?
                .map(|texts| {
                    texts
                        .iter()
                        .map(|text| {
                            HiddenEntry::parse(text).ok_or_else(|| {
                                invalid(
                                    key,
                                    "must hold addresses, addresses with a prefix length, or node \
                                     ids (64 lowercase hex digits)",
                                )
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()
        };
        let mut o = P2pOptions::default();
        let small = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        o.ban_seconds = int("server.banSeconds", 0)?.map_or(o.ban_seconds, small);
        int("server.logLevel", 0)?;
        if let Some(hostname) = get("server.hostname") {
            let text = hostname.as_str().unwrap_or_default();
            ip(text, "server.hostname")?;
            let listen = || {
                invalid(
                    "server.hostname",
                    "cannot be listened on with a prefix length",
                )
            };
            o.host = text.parse().map_err(|_| listen())?;
        }
        if get("server.transport").is_some() {
            return Err(invalid(
                "server.transport",
                "is not an option: every connection is wss://, with no plaintext transport",
            ));
        }
        if let Some(pins) = list("pinnedPeers")? {
            let pin = |text: &String| {
                PinnedPeer::parse(text).ok_or_else(|| {
                    invalid(
                        "pinnedPeers",
                        "must hold entries written <ip>@<64 lowercase hex digits of a node id>",
                    )
                })
            };
            o.pinned_peers = pins.iter().map(pin).collect::<Result<_, _>>()?;
        }
        if let Some(hidden) = entries("hiddenPeers")? {
            o.hidden_peers = hidden;
        }
        if let Some(role) = get("relayRole") {
            let named = role.as_str().and_then(Role::parse);
            o.relay_role = named.ok_or_else(|| {
                invalid("relayRole", "must be \"public\", \"private\" or \"sentry\"")
            })?;
        }
        if let Some(sentries) = entries("sentries")? {
            o.sentries = sentries;
        }
        match (o.relay_role, o.sentries.is_empty()) {
            (Role::Private, true) => {
                return Err(invalid(
                    "sentries",
                    "must name at least one sentry when relayRole is \"private\"",
                ));
            }
            (Role::Public | Role::Sentry, false) => {
                return Err(invalid(
                    "sentries",
                    "is for a private relay: relayRole must be \"private\"",
                ));
            }
            (Role::Sentry, true) if o.hidden_peers.is_empty() => {
                return Err(invalid(
                    "hiddenPeers",
                    "must name the private relay a sentry stands in front of, or it would be \
                     named in getPeers answers",
                ));
            }
            _ => {}
        }
        if let Some(port) = int("server.port", 1)? {
            o.port = u16::try_from(port).map_err(|_| invalid("server.port", "is over 65535"))?;
        }
        let count = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        o.minimum_network_reach =
            int("minimumNetworkReach", 0)?.map_or(o.minimum_network_reach, count);
        o.verify_timeout = int("verifyTimeout", 0)?.map_or(o.verify_timeout, Duration::from_millis);
        o.get_blocks_timeout =
            int("getBlocksTimeout", 0)?.map_or(o.get_blocks_timeout, Duration::from_millis);
        o.max_same_subnet_peers =
            int("maxSameSubnetPeers", 0)?.map_or(o.max_same_subnet_peers, count);
        o.max_peers_per_subnet = int("maxPeersPerSubnet", 1)?.map_or(o.max_peers_per_subnet, count);
        o.max_subnet_connections =
            int("maxSubnetConnections", 1)?.map_or(o.max_subnet_connections, count);
        o.max_subnet_handshakes =
            int("maxSubnetHandshakes", 1)?.map_or(o.max_subnet_handshakes, count);
        o.max_address_connections =
            int("maxAddressConnections", 1)?.map_or(o.max_address_connections, count);
        o.max_inbound_connections =
            int("maxInboundConnections", 1)?.map_or(o.max_inbound_connections, count);
        o.reserved_inbound_connections =
            int("reservedInboundConnections", 0)?.map_or(o.reserved_inbound_connections, count);
        if o.reserved_inbound_connections >= o.max_inbound_connections {
            return Err(invalid(
                "reservedInboundConnections",
                "must be below maxInboundConnections, or strangers would get no socket",
            ));
        }
        if let Some(seconds) = int("idleAfterHelloSeconds", 1)? {
            if seconds > MAX_SECONDS {
                let key = "idleAfterHelloSeconds";
                return Err(invalid(key, &format!("must be at most {MAX_SECONDS}")));
            }
            o.idle_after_hello = Duration::from_secs(seconds);
        }
        let errors = int("maxPeerSequentialErrors", 0)?;
        o.max_peer_sequential_errors = errors.map_or(o.max_peer_sequential_errors, small);
        if let Some(seconds) = int("finalityConflictDisconnectSeconds", 1)? {
            if seconds > MAX_SECONDS {
                let key = "finalityConflictDisconnectSeconds";
                return Err(invalid(key, &format!("must be at most {MAX_SECONDS}")));
            }
            o.finality_conflict_disconnect = Duration::from_secs(seconds);
        }
        o.rate_limit = int("rateLimit", 1)?.map_or(o.rate_limit, small);
        let posts = int("rateLimitPostTransactions", 1)?;
        o.rate_limit_post_transactions = posts.map_or(o.rate_limit_post_transactions, small);
        o.minimum_versions = list("minimumVersions")?.unwrap_or(o.minimum_versions);
        let mut globs = |key: &str| {
            list(key)?
                .map(|entries| address_globs(key, entries, &mut o.warnings))
                .transpose()
        };
        o.whitelist = globs("whitelist")?.unwrap_or(o.whitelist);
        o.blacklist = globs("blacklist")?.unwrap_or(o.blacklist);
        list("ntp")?;
        o.remote_access = list("remoteAccess")?.unwrap_or(o.remote_access);
        for entry in &o.remote_access {
            ip(entry, "remoteAccess")?;
        }
        for entry in list("dns")?.unwrap_or_default() {
            ip(&entry, "dns")?;
        }
        let reach = int("minimumValidatorReach", 0)?;
        o.minimum_validator_reach = reach.map(small).or(o.minimum_validator_reach);
        #[cfg(feature = "devnet")]
        if let Some(devnet) = get("devnet") {
            o.addressing = crate::devnet::from_options(devnet)?;
            o.deny_file = crate::devnet::deny_file_of(devnet)?;
            o.frozen = flag("devnet.frozen")?.unwrap_or(o.frozen);
        }
        o.network_start = flag("networkStart")?.unwrap_or(o.network_start);
        o.disable_discovery = flag("disableDiscovery")?.unwrap_or(o.disable_discovery);
        o.skip_discovery = flag("skipDiscovery")?.unwrap_or(o.skip_discovery);
        let ignore = flag("ignoreMinimumNetworkReach")?;
        o.ignore_minimum_network_reach = ignore.unwrap_or(o.ignore_minimum_network_reach);
        Ok(o)
    }
}

/// The longest `finalityConflictDisconnectSeconds` and `idleAfterHelloSeconds`: a day.
const MAX_SECONDS: u64 = 86_400;

/// The most transactions one post between relays holds, whatever the pool's
/// `maxTransactionsPerRequest`, and the fewest a relay takes in one post from a peer (the pool's
/// `PEER_BATCH` is the same number), so relays with different values of the option take each
/// other's posts.
pub const POST_BATCH: usize = 40;

/// The entries of `whitelist` or `blacklist` (`key`) in the text a peer's address is compared in:
/// an address in any spelling as the address rules write it (an IPv4-mapped address as IPv4, an
/// IPv6 address in lower case with its zeros run as `::`), and a glob the kernel can match in
/// lower case. Any other entry (a CIDR block, a range, a name) would match no peer, and is refused.
/// An IPv6 glob in a form no address is written in ([`unwritten_ipv6`]) is kept, matches no peer
/// and is named in `warnings`: a node that ran with one before 0.2.3 still starts, and a whitelist
/// that holds nothing else must not become empty, which lets every peer in.
fn address_globs(
    key: &str,
    entries: Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, OptionsError> {
    let read = |entry: String| {
        let trimmed = entry.trim();
        let address = trimmed
            .parse::<IpAddr>()
            .ok()
            .map(|address| address.to_string());
        if let Some(text) = address.as_deref().and_then(is_valid_peer::process) {
            return Ok(text);
        }
        let glob = trimmed.to_ascii_lowercase();
        let is_glob = glob.starts_with(['!', '.']) || glob.contains(['*', '?', '[', ']']);
        if is_glob && heartwood_kernel::ip::is_supported_entry(&glob) {
            // The entry and the form stand in the first 160 characters, which the doctor shows,
            // and the form is no IPv6 address, which it would mask.
            if let Some(form) = unwritten_ipv6(&glob) {
                warnings.push(format!(
                    "the heartwood-p2p option {key}: entry {entry:?} matches no peer: write {form}"
                ));
            }
            return Ok(glob);
        }
        let why = format!(
            "entry {entry:?} is neither an address nor a glob this node can match, so it would \
             match no peer; write a range as a glob, such as \"203.0.113.*\""
        );
        Err(invalid(key, &why))
    };
    entries.into_iter().map(read).collect()
}

/// How the groups of an IPv6 address are written in the text a peer's address is compared in.
const IPV6_FORM: &str = "the first zero groups as \"::\" and every group without leading zeros";

/// The form to write when the IPv6 glob `glob` (lower case) matches no address in the text a
/// peer's address is compared in ([`is_valid_peer::process`]: the first zero group starts the
/// `::`, a group has no leading zero, no IPv6 address has a dotted part, an IPv4-mapped one is
/// written as IPv4), or `None` when it may match one. Only the plain parts are read: a group of
/// hex digits between two `:` (or an end), with nothing but such groups before a `0` group; a
/// negated glob, and one with a class or a zone, is left alone.
fn unwritten_ipv6(glob: &str) -> Option<&'static str> {
    if glob.starts_with('!') || !glob.contains(':') || glob.contains(['[', '%']) {
        return None;
    }
    if glob.contains('.') {
        return Some("an IPv4-mapped address as IPv4, such as \"203.0.113.*\"");
    }
    let hex = |group: &str| !group.is_empty() && group.bytes().all(|b| b.is_ascii_hexdigit());
    let mut plain = true;
    for group in glob.split(':') {
        let led = hex(group) && group.len() > 1 && group.starts_with('0');
        if led || (plain && group == "0") {
            return Some(IPV6_FORM);
        }
        plain &= hex(group);
    }
    None
}

fn invalid(key: &str, reason: &str) -> OptionsError {
    OptionsError {
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

/// A safe integer of at least `min`, from a JSON number or numeric text, as the schema's
/// `Joi.number().integer()` converts it (the kernel's reading of Joi's numbers).
fn integer(value: &Value, key: &str, min: u64) -> Result<u64, OptionsError> {
    let low = i64::try_from(min).unwrap_or(i64::MAX);
    let whole = heartwood_kernel::config::app::integer(value, low, i64::MAX);
    let whole = whole.and_then(|whole| u64::try_from(whole).ok());
    whole.ok_or_else(|| invalid(key, &format!("must be a safe integer of at least {min}")))
}

/// A boolean, or `true` or `false` text of any case, as `Joi.bool()` converts it.
fn boolean(value: &Value, key: &str) -> Result<bool, OptionsError> {
    match value.as_str().map(str::to_ascii_lowercase).as_deref() {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => value
            .as_bool()
            .ok_or_else(|| invalid(key, "must be a boolean")),
    }
}

/// A list of non-empty strings, as `Joi.array().items(Joi.string())` accepts it.
fn strings(value: &Value, key: &str) -> Result<Vec<String>, OptionsError> {
    let items = value
        .as_array()
        .ok_or_else(|| invalid(key, "must be an array"))?;
    let text = |item: &Value| item.as_str().filter(|t| !t.is_empty()).map(str::to_owned);
    items
        .iter()
        .map(|item| text(item).ok_or_else(|| invalid(key, "must hold non-empty strings")))
        .collect()
}

/// An IPv4 or IPv6 address, with an optional prefix length, as `Joi.string().ip()` accepts it.
fn ip(text: &str, key: &str) -> Result<(), OptionsError> {
    let (address, prefix) = text
        .split_once('/')
        .map_or((text, None), |(a, p)| (a, Some(p)));
    let most = match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => 32,
        Ok(IpAddr::V6(_)) => 128,
        Err(_) => return Err(invalid(key, "must be an IP address")),
    };
    match prefix.map(str::parse::<u8>) {
        None => Ok(()),
        Some(Ok(bits)) if bits <= most => Ok(()),
        Some(_) => Err(invalid(key, "has an invalid prefix length")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn options_are_coerced_over_the_defaults() {
        let o = P2pOptions::from_json(&json!({
            "server": {"banSeconds": 10, "hostname": "0.0.0.0", "port": "4003", "logLevel": 0},
            "minimumNetworkReach": " 5 ",
            "verifyTimeout": 30000,
            "whitelist": ["192.0.2.*"],
            "remoteAccess": ["127.0.0.1", "::1", "10.0.0.0/8"],
            "disableDiscovery": "TRUE",
            "skipDiscovery": false,
            "unknown": {"any": 1},
        }))
        .unwrap();
        assert_eq!(o.port, 4003);
        assert_eq!(o.minimum_network_reach, 5);
        assert_eq!(o.verify_timeout, Duration::from_secs(30));
        assert_eq!(o.whitelist, ["192.0.2.*"]);
        assert!(o.disable_discovery && !o.skip_discovery);
        assert_eq!(
            o.get_blocks_timeout,
            P2pOptions::default().get_blocks_timeout
        );
        assert_eq!(
            P2pOptions::from_json(&json!({})).unwrap(),
            P2pOptions::default()
        );
    }

    #[test]
    fn a_transport_option_is_refused_because_there_is_only_wss() {
        for value in [json!("ws"), json!("wss"), json!("both"), json!(1)] {
            let options = json!({"server": {"transport": value}});
            let error = P2pOptions::from_json(&options).unwrap_err();
            assert_eq!(error.key, "server.transport");
        }
    }

    #[test]
    fn the_relay_role_and_the_sentries_are_read_and_a_private_relay_needs_a_sentry() {
        let defaults = P2pOptions::default();
        assert_eq!(defaults.relay_role, Role::Public);
        assert!(defaults.sentries.is_empty());
        let id = "ef".repeat(32);
        let private = json!({"relayRole": "private", "sentries": ["192.0.2.0/24", id]});
        let o = P2pOptions::from_json(&private).unwrap();
        assert_eq!((o.relay_role, o.sentries.len()), (Role::Private, 2));
        let sentry = json!({"relayRole": "sentry", "hiddenPeers": ["10.1.2.3"]});
        let o = P2pOptions::from_json(&sentry).unwrap();
        assert_eq!((o.relay_role, o.hidden_peers.len()), (Role::Sentry, 1));
        for bad in [
            json!({"relayRole": "Private"}),
            json!({"relayRole": 1}),
            json!({"relayRole": "private"}),
            json!({"relayRole": "private", "sentries": []}),
            json!({"relayRole": "private", "sentries": ["host"]}),
            json!({"sentries": ["192.0.2.1"]}),
            json!({"relayRole": "sentry", "sentries": ["192.0.2.1"]}),
            json!({"relayRole": "sentry"}),
            json!({"relayRole": "sentry", "hiddenPeers": []}),
        ] {
            let error = P2pOptions::from_json(&bad).unwrap_err();
            assert!(
                ["relayRole", "sentries", "hiddenPeers"].contains(&error.key.as_str()),
                "{bad}: {error:?}"
            );
        }
    }

    #[test]
    fn hidden_peers_and_the_subnet_limits_are_read_and_default_to_nothing_and_to_256_and_32() {
        let defaults = P2pOptions::default();
        assert!(defaults.hidden_peers.is_empty());
        assert_eq!(
            (
                defaults.max_subnet_connections,
                defaults.max_subnet_handshakes
            ),
            (256, 32)
        );
        let id = "cd".repeat(32);
        let options = json!({
            "hiddenPeers": ["10.0.0.0/8", "192.0.2.7", "2001:db8::/32", id],
            "maxSubnetConnections": 40,
            "maxSubnetHandshakes": "6",
            "maxAddressConnections": 3,
        });
        let o = P2pOptions::from_json(&options).unwrap();
        assert_eq!(o.hidden_peers.len(), 4);
        assert_eq!(o.hidden_peers[3], HiddenEntry::Node(id));
        assert_eq!((o.max_subnet_connections, o.max_subnet_handshakes), (40, 6));
        assert_eq!(defaults.max_address_connections, 8);
        assert_eq!(defaults.max_peers_per_subnet, 16);
        let few = P2pOptions::from_json(&json!({"maxPeersPerSubnet": 4})).unwrap();
        assert_eq!(few.max_peers_per_subnet, 4);
        assert!(P2pOptions::from_json(&json!({"maxPeersPerSubnet": 0})).is_err());
        assert_eq!(o.max_address_connections, 3);
        assert_eq!(
            (
                defaults.max_inbound_connections,
                defaults.reserved_inbound_connections
            ),
            (512, 128)
        );
        let total = json!({"maxInboundConnections": 40, "reservedInboundConnections": 8});
        let o = P2pOptions::from_json(&total).unwrap();
        assert_eq!(
            (o.max_inbound_connections, o.reserved_inbound_connections),
            (40, 8)
        );
        // A reserve that is all of the limit would leave strangers nothing; a limit of nothing
        // would refuse every connection.
        let all = json!({"maxInboundConnections": 8, "reservedInboundConnections": 8});
        let error = P2pOptions::from_json(&all).unwrap_err();
        assert_eq!(error.key, "reservedInboundConnections");
        let error = P2pOptions::from_json(&json!({"maxInboundConnections": 0})).unwrap_err();
        assert_eq!(error.key, "maxInboundConnections");
        assert_eq!(defaults.idle_after_hello, Duration::from_secs(60));
        let idle = P2pOptions::from_json(&json!({"idleAfterHelloSeconds": 30})).unwrap();
        assert_eq!(idle.idle_after_hello, Duration::from_secs(30));
        for bad in [json!(0), json!(86_401)] {
            let error = P2pOptions::from_json(&json!({"idleAfterHelloSeconds": bad}));
            assert_eq!(error.unwrap_err().key, "idleAfterHelloSeconds");
        }
        for bad in [
            json!(["10.0.0.0/33"]),
            json!(["host"]),
            json!([&"AB".repeat(32)]),
            json!([""]),
            json!("10.0.0.1"),
        ] {
            let error = P2pOptions::from_json(&json!({"hiddenPeers": bad})).unwrap_err();
            assert_eq!(error.key, "hiddenPeers");
        }
        // A limit of nothing would refuse every connection of a block.
        for key in [
            "maxSubnetConnections",
            "maxSubnetHandshakes",
            "maxAddressConnections",
        ] {
            let error = P2pOptions::from_json(&json!({ key: 0 })).unwrap_err();
            assert_eq!(error.key, key);
        }
    }

    #[test]
    fn pinned_peers_are_read_as_an_address_and_a_node_id() {
        let id = "ab".repeat(32);
        let read = |entry: &str| PinnedPeer::parse(entry).map(|pin| pin.ip.to_string());
        assert_eq!(read(&format!("10.0.0.1@{id}")), Some("10.0.0.1".into()));
        assert_eq!(
            read(&format!("10.0.0.1:4002@{id}")),
            Some("10.0.0.1".into())
        );
        assert_eq!(
            read(&format!("2001:db8::1@{id}")),
            Some("2001:db8::1".into())
        );
        assert_eq!(
            read(&format!("[2001:db8::1]:4002@{id}")),
            Some("2001:db8::1".into())
        );
        assert_eq!(
            read(&format!("::ffff:10.0.0.1@{id}")),
            Some("10.0.0.1".into())
        );
        for bad in [
            id.clone(),
            format!("@{id}"),
            format!("10.0.0.1@{}", &id[2..]),
            format!("10.0.0.1@{}", id.to_uppercase()),
            format!("10.0.0.1@{}zz", &id[2..]),
            format!("10.0.0.1:0@{id}"),
            format!("10.0.0.1:99999@{id}"),
            format!("10.0.0.1:x@{id}"),
            format!("localhost@{id}"),
            format!("[10.0.0.1]:4002@{id}"),
            format!("[2001:db8::1]@{id}"),
            format!("[2001:db8::1]:0@{id}"),
            "10.0.0.1@".to_owned(),
        ] {
            assert_eq!(PinnedPeer::parse(&bad), None, "{bad}");
        }
        let options = json!({"pinnedPeers": [format!("10.0.0.1@{id}")]});
        let o = P2pOptions::from_json(&options).unwrap();
        assert_eq!(o.pinned_peers.len(), 1);
        assert_eq!(o.pinned_peers[0].node_id, id);
        assert!(P2pOptions::default().pinned_peers.is_empty());
        let error = P2pOptions::from_json(&json!({"pinnedPeers": ["10.0.0.1"]})).unwrap_err();
        assert_eq!(error.key, "pinnedPeers");
    }

    #[test]
    fn the_server_options_are_read() {
        let o = P2pOptions::from_json(&json!({
            "server": {"hostname": "127.0.0.11", "banSeconds": "30"},
            "remoteAccess": ["127.0.0.111", "10.0.0.0/8"],
            "minimumValidatorReach": 27,
        }))
        .unwrap();
        assert_eq!(o.host, "127.0.0.11".parse::<IpAddr>().unwrap());
        assert_eq!(o.ban_seconds, 30);
        assert_eq!(o.remote_access, ["127.0.0.111", "10.0.0.0/8"]);
        assert_eq!(o.minimum_validator_reach, Some(27));
        let defaults = P2pOptions::default();
        assert_eq!(defaults.host.to_string(), "0.0.0.0");
        assert_eq!(
            defaults.remote_access,
            ["127.0.0.1", "::ffff:127.0.0.1", "::1"]
        );
        assert_eq!(
            (defaults.ban_seconds, defaults.addressing),
            (10, Addressing::Off)
        );
        let none = P2pOptions::from_json(&json!({"remoteAccess": []})).unwrap();
        assert!(none.remote_access.is_empty());
        let prefixed = json!({"server": {"hostname": "0.0.0.0/0"}});
        assert_eq!(
            P2pOptions::from_json(&prefixed).unwrap_err().key,
            "server.hostname"
        );
    }

    #[cfg(feature = "devnet")]
    #[test]
    fn a_devnet_node_reads_its_addressing() {
        let alias = json!({"devnet": {"addressing": "alias", "address": "127.0.0.12"}});
        let address = "127.0.0.12".parse().unwrap();
        let o = P2pOptions::from_json(&alias).unwrap();
        assert_eq!(o.addressing, Addressing::Alias { address });
        assert_eq!(o.addressing.bind_address(), Some(address));
        let off = P2pOptions::from_json(&json!({"devnet": {"addressing": "off"}})).unwrap();
        assert_eq!(off.addressing, Addressing::Off);
        assert_eq!((o.deny_file, off.deny_file), (None, None));
        let path = "/run/devnet/node2/partition.deny";
        let deny =
            json!({"devnet": {"addressing": "alias", "address": "127.0.0.12", "denyFile": path}});
        let deny = P2pOptions::from_json(&deny).unwrap();
        assert_eq!(deny.deny_file, Some(path.into()));
        for (devnet, key) in [
            (json!({"addressing": "alias"}), "devnet.address"),
            (
                json!({"addressing": "alias", "address": "here"}),
                "devnet.address",
            ),
            (json!({"addressing": "bridge"}), "devnet.addressing"),
            (
                json!({"addressing": "alias", "address": "127.0.0.12", "denyFile": "x.deny"}),
                "devnet.denyFile",
            ),
        ] {
            let error = P2pOptions::from_json(&json!({ "devnet": devnet })).unwrap_err();
            assert_eq!(error.key, key);
        }
    }

    #[cfg(feature = "devnet")]
    #[test]
    fn a_devnet_relay_reads_its_freeze() {
        let devnet = |frozen: serde_json::Value| {
            let block = json!({"addressing": "alias", "address": "127.0.0.16", "frozen": frozen});
            json!({ "devnet": block })
        };
        let alias = json!({"devnet": {"addressing": "alias", "address": "127.0.0.16"}});
        assert!(!P2pOptions::from_json(&alias).unwrap().frozen);
        assert!(!P2pOptions::default().frozen);
        assert!(P2pOptions::from_json(&devnet(json!(true))).unwrap().frozen);
        assert!(!P2pOptions::from_json(&devnet(json!(false))).unwrap().frozen);
        for refused in [json!(1), json!("frozen"), json!({})] {
            let error = P2pOptions::from_json(&devnet(refused)).unwrap_err();
            assert_eq!(error.key, "devnet.frozen");
        }
    }

    #[test]
    fn invalid_options_are_refused() {
        for (options, key) in [
            (json!({"server": {"port": 0}}), "server.port"),
            (json!({"server": {"port": "4002.5"}}), "server.port"),
            (
                json!({"server": {"hostname": "localhost"}}),
                "server.hostname",
            ),
            (json!({"rateLimit": 0}), "rateLimit"),
            (
                json!({"minimumNetworkReach": "20.50"}),
                "minimumNetworkReach",
            ),
            (json!({"minimumNetworkReach": "1.5"}), "minimumNetworkReach"),
            (json!({"minimumNetworkReach": null}), "minimumNetworkReach"),
            (json!({"whitelist": "*"}), "whitelist"),
            (json!({"blacklist": [""]}), "blacklist"),
            (
                json!({"blacklist": ["1.2.3.4", "10.0.0.(1|2)"]}),
                "blacklist",
            ),
            (json!({"dns": ["8.8.8.8", "dns.google"]}), "dns"),
            (json!({"remoteAccess": ["localhost"]}), "remoteAccess"),
            (
                json!({"minimumValidatorReach": -1}),
                "minimumValidatorReach",
            ),
            (json!({"networkStart": "yes"}), "networkStart"),
            (
                json!({"maxSameSubnetPeers": 9_007_199_254_740_992_u64}),
                "maxSameSubnetPeers",
            ),
        ] {
            let error = P2pOptions::from_json(&options).unwrap_err();
            assert_eq!(error.key, key, "{options}");
        }
        assert!(P2pOptions::from_json(&json!([])).is_err());
    }

    #[test]
    fn list_entries_are_read_as_the_peer_s_address_is_written_and_others_are_refused() {
        let read = |key: &str, entry: &str| {
            let options = P2pOptions::from_json(&json!({ key: [entry] }))?;
            let list = if key == "whitelist" {
                options.whitelist
            } else {
                options.blacklist
            };
            Ok::<_, OptionsError>(list)
        };
        for key in ["whitelist", "blacklist"] {
            // An address in any spelling is kept in the text a peer's address is compared in.
            for (entry, kept) in [
                ("203.0.113.7", "203.0.113.7"),
                ("203.0.113.7 ", "203.0.113.7"),
                ("::ffff:203.0.113.7", "203.0.113.7"),
                ("2001:DB8::7", "2001:db8::7"),
                ("2001:db8:0:0:0:0:0:7", "2001:db8::7"),
                ("203.0.113.*", "203.0.113.*"),
                ("2001:DB8::*", "2001:db8::*"),
            ] {
                assert_eq!(read(key, entry).unwrap(), [kept], "{key} {entry:?}");
            }
            // An entry that would match no peer stops the start, and names the form that works.
            for entry in [
                "203.0.113.0/24",
                "203.0.113.7/32",
                "203.0.113.0-203.0.113.255",
                "peer.example",
                "10.0.0.(1|2)",
            ] {
                let error = read(key, entry).unwrap_err();
                assert_eq!(error.key, key, "{entry:?}");
                assert!(error.reason.contains("203.0.113.*"), "{entry:?}");
            }
        }
        // An IPv6 glob is kept; one that is not written as the peer's address is written (zeros
        // written out before the first `::`, a group with a leading zero, a dotted tail) matches
        // no peer, as before, and is named in a warning with the form that works.
        for key in ["whitelist", "blacklist"] {
            for entry in [
                "2001:db8::*",
                "*:0:*",
                "2001:db8::1:0:*",
                "fe80::*",
                "::ffff:*",
            ] {
                assert_eq!(read(key, entry).unwrap(), [entry], "{key} {entry:?}");
                let options = P2pOptions::from_json(&json!({ key: [entry] })).unwrap();
                assert!(options.warnings.is_empty(), "{key} {entry:?}");
            }
            let groups = "the first zero groups as \"::\"";
            let mapped = "\"203.0.113.*\"";
            for (entry, form) in [
                ("2001:db8:0:0:*", groups),
                ("2001:DB8:0:*", groups),
                ("0:*", groups),
                ("2001:0db8:*", "without leading zeros"),
                ("2001:db8::00:*", "without leading zeros"),
                ("*:0DB8:*", "without leading zeros"),
                ("::ffff:203.0.113.*", mapped),
                ("2001:db8::203.0.113.*", mapped),
            ] {
                // The entry stays, so a list that holds nothing else is neither empty nor `*`.
                let kept = [entry.to_ascii_lowercase()];
                assert_eq!(read(key, entry).unwrap(), kept, "{key} {entry:?}");
                let options = P2pOptions::from_json(&json!({ key: [entry, "fe80::*"] })).unwrap();
                let [warning] = options.warnings.as_slice() else {
                    panic!("{key} {entry:?}: {:?}", options.warnings);
                };
                let named = format!("the heartwood-p2p option {key}: entry {entry:?}");
                assert!(warning.starts_with(&named), "{warning}");
                assert!(warning.contains("matches no peer"), "{warning}");
                assert!(warning.contains(form), "{warning}");
                // The doctor shows the first 160 characters.
                assert!(warning.chars().count() <= 160, "{warning}");
            }
            // None of those globs matches a peer's address: an address of each form they mean.
            for address in [
                "2001:db8::7",
                "2001:db8:0:0:1:1:1:1",
                "203.0.113.7",
                "::ffff:203.0.113.7",
            ] {
                let peer = is_valid_peer::process(address).unwrap();
                for glob in ["2001:db8:0:0:*", "2001:0db8:*", "::ffff:203.0.113.*"] {
                    let list = [glob.to_owned()];
                    assert!(
                        !heartwood_kernel::ip::is_blacklisted(&list, &peer),
                        "{glob} {peer}"
                    );
                    assert!(
                        !heartwood_kernel::ip::is_whitelisted(&list, &peer),
                        "{glob} {peer}"
                    );
                }
            }
        }
        // The kept text matches the peer's address as the address rules write it.
        let blacklist = read("blacklist", "2001:DB8:0:1:1:1:1:1").unwrap();
        let peer = is_valid_peer::process("2001:db8:0:1:1:1:1:1").unwrap();
        assert!(heartwood_kernel::ip::is_blacklisted(&blacklist, &peer));
    }

    #[test]
    fn the_finality_conflict_period_is_600_seconds_by_default() {
        let read = P2pOptions::from_json(&json!({})).unwrap();
        assert_eq!(read.finality_conflict_disconnect, Duration::from_secs(600));
        assert_eq!(P2pOptions::default(), read);
    }

    #[test]
    fn the_finality_conflict_period_takes_1_to_86400_seconds() {
        let key = "finalityConflictDisconnectSeconds";
        for seconds in [1_u64, 60, 86_400] {
            let read = P2pOptions::from_json(&json!({ key: seconds })).unwrap();
            assert_eq!(read.finality_conflict_disconnect.as_secs(), seconds);
        }
        let text = P2pOptions::from_json(&json!({ key: "60" })).unwrap();
        assert_eq!(text.finality_conflict_disconnect, Duration::from_secs(60));
        for seconds in [0_u64, 86_401] {
            let error = P2pOptions::from_json(&json!({ key: seconds })).unwrap_err();
            assert_eq!(error.key, key, "{seconds}");
        }
        let over = P2pOptions::from_json(&json!({ key: 86_401 })).unwrap_err();
        assert_eq!(over.reason, "must be at most 86400");
        let under = P2pOptions::from_json(&json!({ key: 0 })).unwrap_err();
        assert_eq!(under.reason, "must be a safe integer of at least 1");
    }

    #[test]
    fn an_option_under_its_earlier_name_is_refused_with_the_name_to_use() {
        for (old, new) in heartwood_kernel::config::names::OLD_OPTIONS {
            let error = P2pOptions::from_json(&json!({ *old: 3 })).unwrap_err();
            assert_eq!(error.key, *old);
            assert!(error.to_string().contains(&format!("use {new}")), "{error}");
            let read = P2pOptions::from_json(&json!({ *new: 3 })).unwrap();
            assert_eq!(read.minimum_validator_reach, Some(3));
        }
    }

    #[test]
    fn numeric_text_is_read_as_joi_reads_it() {
        let read = |text: &str| integer(&json!(text), "k", 0).ok();
        assert_eq!(read("20"), Some(20));
        assert_eq!(read(" +20 "), Some(20));
        assert_eq!(read("20.0"), Some(20));
        assert_eq!(read("020"), Some(20));
        assert_eq!(read("2e1"), Some(20));
        assert_eq!(read("0"), Some(0));
        // Joi reads `-0` as 0, and refuses as unsafe a number that does not print back as its text.
        assert_eq!(read("-0"), Some(0));
        assert_eq!(read(".2e2"), None);
        assert_eq!(read("1.5"), None);
        assert_eq!(read("0x10"), None);
        assert_eq!(read("Infinity"), None);
        assert_eq!(read(""), None);
        assert_eq!(read("."), None);
        assert_eq!(read("1e"), None);
        assert_eq!(integer(&json!(20.0), "k", 0).ok(), Some(20));
        assert_eq!(integer(&json!(-1), "k", 0).ok(), None);
    }
}
