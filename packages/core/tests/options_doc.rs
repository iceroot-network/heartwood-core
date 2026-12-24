//! `docs/spec/config.md` and the options of the API and indexer packages agree: the options the
//! document lists are the ones the code reads, each default is the code's default, each range is
//! the range the code accepts and refuses, and the fixed bounds of the indexer are the
//! constants. The document is the specification; a change to either side that the other does not
//! follow fails here.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use heartwood_core::options;
use serde_json::{Value, json};

/// The rows of the table that follows the heading `heading`: the cells of each row, without the
/// outer bars, the header and the separator left out.
fn table(heading: &str) -> Vec<Vec<String>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/config.md");
    let text = std::fs::read_to_string(path).expect("the specification file");
    let start = text
        .find(heading)
        .unwrap_or_else(|| panic!("{heading} is in the file"));
    let rest = &text[start + heading.len()..];
    let rows: Vec<Vec<String>> = rest
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| {
            let cells = line.trim().trim_matches('|').split('|');
            cells.map(|cell| cell.trim().to_owned()).collect()
        })
        .collect();
    assert!(!rows.is_empty(), "{heading} has a table");
    rows
}

/// The text of a code span: `` `x` `` is `x`.
fn code(cell: &str) -> &str {
    cell.trim_matches('`')
}

/// A number with its thousands separated by commas, as the document writes it.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn number(text: &str) -> u64 {
    text.replace(',', "").parse().expect("a number")
}

/// `{ "a": { "b": value } }` for the key `a.b`.
fn nest(key: &str, value: Value) -> Value {
    key.rsplit('.')
        .fold(value, |inner, part| json!({ part: inner }))
}

/// The dotted keys the source of `function` in `options.rs` reads: its quoted keys that name a
/// leaf (a key that is the beginning of another is an object the code only checks).
fn keys_read(function: &str) -> BTreeSet<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/options.rs");
    let text = std::fs::read_to_string(path).expect("the options source");
    let start = text.find(function).expect("the function");
    let body = &text[start..];
    let end = body.find("\n}\n").expect("the end of the function");
    let body = &body[..end];
    let mut keys = BTreeSet::new();
    for piece in body.split('"').skip(1).step_by(2) {
        let known = ["server.", "plugins.", "options."];
        let key = piece.chars().all(|c| c.is_ascii_alphanumeric() || c == '.');
        if key && known.iter().any(|prefix| piece.starts_with(prefix)) {
            keys.insert(piece.to_owned());
        }
    }
    let all = keys.clone();
    keys.retain(|key| {
        !all.iter()
            .any(|other| other.starts_with(&format!("{key}.")))
    });
    keys
}

/// The documented options of a package: the key, the type cell and the default cell.
fn documented(heading: &str) -> Vec<(String, String, String)> {
    let row = |cells: Vec<String>| {
        let (key, kind, default) = (cells[0].clone(), cells[1].clone(), cells[2].clone());
        assert_eq!(
            cells.last().map(String::as_str),
            Some("none"),
            "{key}: no effect on consensus"
        );
        (code(&key).to_owned(), kind, default)
    };
    table(heading).into_iter().map(row).collect()
}

/// The range a type cell states: `1 to 65,535` or `at least 1`.
fn range(kind: &str) -> Option<(u64, Option<u64>)> {
    if let Some((low, high)) = kind.split_once(" to ") {
        let low = low.rsplit(' ').next().expect("a low end");
        return Some((number(low), Some(number(high))));
    }
    let low = kind.split_once("at least ")?.1;
    Some((number(low), None))
}

/// The options the package builds from `entry`.
trait Package {
    type Config: std::fmt::Debug;
    fn build(entry: &Value)
    -> Result<Option<Self::Config>, heartwood_kernel::config::OptionsError>;
    /// What the code makes of the option `key`, as the document writes a default.
    fn shown(config: &Self::Config, key: &str) -> Option<String>;
}

struct Api;
struct Indexer;

fn seconds(duration: Duration) -> String {
    duration.as_secs().to_string()
}

impl Package for Api {
    type Config = heartwood_api::ApiConfig;
    fn build(
        entry: &Value,
    ) -> Result<Option<Self::Config>, heartwood_kernel::config::OptionsError> {
        options::api(entry, Some(27_669))
    }
    fn shown(config: &Self::Config, key: &str) -> Option<String> {
        let (limit, edge) = (&config.rate_limit, &config.limits);
        Some(match key {
            "server.http.enabled" => config.enabled.to_string(),
            "server.http.host" => config.address.ip().to_string(),
            "server.http.port" => config.address.port().to_string(),
            "server.https.enabled" => config.https.to_string(),
            "plugins.rateLimit.enabled" => limit.enabled.to_string(),
            "plugins.rateLimit.requests" => limit.requests.to_string(),
            "plugins.rateLimit.windowSeconds" => limit.window_seconds.to_string(),
            "plugins.trustedProxies" => config.trusted_proxies.len().to_string(),
            "options.disclosePeers" => config.disclose_peers.to_string(),
            "options.edge.maxConnections" => edge.max_connections.to_string(),
            "options.edge.maxInFlight" => edge.max_in_flight.to_string(),
            "options.edge.idleSeconds" => seconds(edge.idle_timeout),
            "options.edge.bodySeconds" => seconds(edge.body_timeout),
            _ => return None,
        })
    }
}

impl Package for Indexer {
    type Config = heartwood_indexer::server::ServerConfig;
    fn build(
        entry: &Value,
    ) -> Result<Option<Self::Config>, heartwood_kernel::config::OptionsError> {
        options::indexer(entry, Some(27_670))
    }
    fn shown(config: &Self::Config, key: &str) -> Option<String> {
        Some(match key {
            "server.http.enabled" => "true".to_owned(),
            "server.http.host" => config.address.ip().to_string(),
            "server.http.port" => config.address.port().to_string(),
            "options.edge.maxConnections" => config.max_connections.to_string(),
            "options.edge.maxInFlight" => config.max_in_flight.to_string(),
            "options.edge.maxStreams" => config.max_streams.to_string(),
            "options.edge.idleSeconds" => seconds(config.idle_timeout),
            "options.edge.bodySeconds" => seconds(config.body_timeout),
            "options.clients.maxConnections" => config.clients.connections.to_string(),
            "options.clients.maxStreams" => config.clients.streams.to_string(),
            "options.clients.maxInFlight" => config.clients.requests.to_string(),
            "options.clients.trustLoopback" => (!config.clients.exempt.is_empty()).to_string(),
            "options.clients.trustedProxies" => config.clients.trusted_proxies.len().to_string(),
            _ => return None,
        })
    }
}

/// The checks every package's table passes.
fn agree<P: Package>(heading: &str, function: &str) {
    let rows = documented(heading);
    let listed: BTreeSet<String> = rows.iter().map(|(key, ..)| key.clone()).collect();
    assert_eq!(
        listed,
        keys_read(function),
        "the options listed are the options the code reads"
    );
    let defaults = P::build(&json!({}))
        .expect("the defaults are accepted")
        .expect("served");
    for (key, kind, default) in &rows {
        // The default the document states is the code's.
        if key == "server.http.port" {
            assert!(default.contains("ports."), "{key}: {default}");
            let port = P::shown(&defaults, key).expect("shown");
            assert_eq!(
                port,
                if heading.contains("api") {
                    "27669"
                } else {
                    "27670"
                }
            );
        } else {
            let default = code(default);
            let shown = P::shown(&defaults, key).unwrap_or_else(|| panic!("{key} is known"));
            match default {
                "none" => assert_eq!(shown, "0", "{key}"),
                text => assert_eq!(shown, text, "{key}: the documented default"),
            }
        }
        // The range the document states is the one the code accepts and refuses.
        if let Some((low, high)) = range(kind) {
            let set = |n: u64| P::build(&nest(key, json!(n)));
            let shown_at = |n: u64| P::shown(&set(n).expect("accepted").expect("served"), key);
            assert_eq!(shown_at(low), Some(low.to_string()), "{key}: the low end");
            assert!(set(low - 1).is_err(), "{key}: below the low end");
            if let Some(high) = high {
                assert_eq!(
                    shown_at(high),
                    Some(high.to_string()),
                    "{key}: the high end"
                );
                assert!(set(high + 1).is_err(), "{key}: above the high end");
            }
        }
        if kind == "boolean" {
            assert!(
                P::build(&nest(key, json!(["no"]))).is_err(),
                "{key}: a list is no boolean"
            );
        }
        if kind.starts_with("IP address text") && !key.starts_with("plugins") {
            assert!(P::build(&nest(key, json!("a host name"))).is_err(), "{key}");
        }
    }
}

#[test]
fn the_api_options_of_the_document_are_the_options_of_the_code() {
    agree::<Api>("### heartwood-api", "pub fn api(");
    // The options with a meaning beyond a number.
    let on = |entry: Value| Api::build(&entry).unwrap().unwrap();
    assert!(
        on(json!({"server": {"http": {"host": "0.0.0.0"}}}))
            .address
            .ip()
            .is_unspecified()
    );
    assert!(
        Api::build(&json!({"server": {"http": {"enabled": false}}}))
            .unwrap()
            .is_none()
    );
    assert!(Api::build(&json!({"server": {"https": {"enabled": true}}})).is_err());
    let proxies = on(json!({"plugins": {"trustedProxies": ["127.0.0.1", "::1"]}}));
    assert_eq!(proxies.trusted_proxies.len(), 2);
    assert!(Api::build(&json!({"plugins": {"trustedProxies": ["a proxy"]}})).is_err());
    assert!(on(json!({"options": {"disclosePeers": true}})).disclose_peers);
    // A network that states no port leaves it to the operator.
    assert!(options::api(&json!({}), None).is_err());
    let named = options::api(&json!({"server": {"http": {"port": 8080}}}), None);
    assert_eq!(named.unwrap().unwrap().address.port(), 8080);
}

#[test]
fn the_indexer_options_of_the_document_are_the_options_of_the_code() {
    agree::<Indexer>("### heartwood-indexer", "pub fn indexer(");
    assert!(
        Indexer::build(&json!({"server": {"http": {"enabled": false}}}))
            .unwrap()
            .is_none()
    );
    assert!(options::indexer(&json!({}), None).is_err());
    let named = options::indexer(&json!({"server": {"http": {"port": 8081}}}), None);
    assert_eq!(named.unwrap().unwrap().address.port(), 8081);
}

#[test]
fn the_logger_live_file_limit_of_the_document_is_the_code_default() {
    let rows = table("### heartwood-logger");
    let row = rows
        .iter()
        .find(|row| code(&row[0]) == "fileRotator.maxLiveBytes")
        .expect("the option is documented");
    assert_eq!(code(&row[2]), grouped(25 * 1024 * 1024));
    let logger = |entry: Value| options::logger(&entry, &Default::default());
    assert_eq!(logger(json!({})).unwrap().max_live_bytes, 25 * 1024 * 1024);
    let set = logger(json!({"fileRotator": {"maxLiveBytes": 0}}));
    assert_eq!(set.unwrap().max_live_bytes, 0);
    assert!(logger(json!({"fileRotator": {"maxLiveBytes": -1}})).is_err());
}

#[test]
fn the_fixed_bounds_of_the_indexer_in_the_document_are_the_constants() {
    use heartwood_indexer::{reader, server, sse, writer};
    let rows = table("**Fixed bounds of the indexer that are not options.**");
    let value = |bound: &str| {
        let row = rows.iter().find(|row| row[0] == bound);
        row.unwrap_or_else(|| panic!("{bound} is listed")).clone()
    };
    let secs = |duration: Duration| format!("{} seconds", duration.as_secs());
    assert_eq!(
        value("Read connections of the index")[1],
        reader::MAX_CONNECTIONS.to_string()
    );
    assert!(value("Read connections of the index")[2].contains(&secs(reader::WAIT)));
    assert_eq!(
        value("Time budget of one read")[1],
        secs(reader::READ_BUDGET)
    );
    assert_eq!(value("Event stream keepalive")[1], secs(sse::KEEPALIVE));
    assert_eq!(value("Events read per step")[1], sse::BATCH.to_string());
    assert_eq!(value("Events kept")[1], grouped(writer::EVENT_RETENTION));
    assert_eq!(value("Stop wait")[1], secs(server::STOP_WAIT));
    use heartwood_indexer::routes::{MAX_BODY_BYTES, request};
    let body = u64::try_from(MAX_BODY_BYTES).expect("a size");
    assert_eq!(value("Request body")[1], format!("{} bytes", grouped(body)));
    let (offset, limit) = (value("`offset`, `limit`")[1].clone(), request::LIMIT_MAX);
    assert_eq!(
        offset,
        format!("0 to {} and 1 to {limit}", grouped(request::OFFSET_MAX))
    );
}

#[test]
fn upgrade_guide_peer_floor_order_matches_the_loaded_options() {
    use heartwood_crypto::{Hrp, Milestones};
    use heartwood_kernel::config::Env;
    use heartwood_p2p::utils::is_valid_version::is_valid_version;

    let guide = include_str!("../../../docs/operating.md");
    let paragraph = guide
        .split_once("**Peer software versions.**")
        .unwrap()
        .1
        .split("\n- ")
        .next()
        .unwrap();
    for required in [
        "`p2p.minimumVersions` takes precedence",
        "`minimumVersions` option of `heartwood-p2p`",
        "`app.json`",
        "`>=MAJOR.MINOR.0`",
    ] {
        assert!(paragraph.contains(required), "{required}");
    }
    let accepts = |ranges: Option<Value>, entry: Value| {
        let mut first = json!({"height":1, "activeValidators":53, "blockTime":8});
        if let Some(ranges) = ranges {
            first["p2p.minimumVersions"] = ranges;
        }
        let text = json!({"milestones":[first]});
        let milestones = Milestones::load(&text.to_string(), Hrp::Tice).unwrap();
        let options = options::p2p(&entry, &Env::default()).unwrap();
        is_valid_version(
            Some(heartwood_core::VERSION),
            milestones.at(1),
            &options.minimum_versions,
            "devnet",
        )
    };
    let strict = json!({"minimumVersions":[">=99.0.0"]});
    assert!(accepts(Some(json!([">=0.1.0"])), strict.clone()));
    assert!(!accepts(None, strict));
    assert!(!accepts(None, json!({"minimumVersions":[]})));
    assert!(accepts(None, json!({})));
}
