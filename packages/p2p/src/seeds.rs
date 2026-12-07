//! Seeds and peer sources.
//!
//! A seed entry is an address and the id of the node expected there ([`SeedEntry`]): a release
//! lists its seeds that way, a fetched list adds entries of the same form, and an operator may
//! also list a peer by address alone. An entry is a hint: the node key it presents on connect is
//! what authenticates it, and a dial to an entry with an id is pinned to that id
//! (`docs/spec/wire.md`, "Seeds" and "Dialling"). The HTTPS refresh of the release list is the
//! node program's, outside this crate, which has no web client.
//!
//! The seeds are `peers.json`'s `list` plus the peers of its first `sources` entry, a plain HTTP
//! URL fetched with a hand-written `GET`. As in the reference, only the first entry is ever read,
//! and a source that cannot be read gives no peers. No seed at all stops the node. A source over
//! HTTPS is refused when the node starts ([`check_sources`]): the client has no TLS.
//!
//! A source that is a path starting with `/` is read as a local JSON file, as the reference's
//! branch for one does, but of at most [`MAX_SOURCE_BYTES`], as a response is. No configuration
//! reaches that branch on either side: `peers.json` takes only URIs for its sources, as the
//! reference's schema does, so only a caller that builds the options itself can give a path.
//!
//! Each read and the connection wait at most [`HTTP_TIMEOUT`], the reference's idle timeout. The
//! reference bounds nothing else, so a server that sent a byte at a time held a fetch for hours: a
//! source's whole fetch ends after [`SOURCE_DEADLINE`].

use std::fs::File;
use std::future::Future;
use std::io::{self, Read as _};
use std::time::Duration;

use heartwood_p2p_wire::replies::PeerAddress;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::errors::SeedError;
use crate::node_id::NodeId;

/// How long a connection, or one read of a response, may take (the reference's HTTP helper).
pub const HTTP_TIMEOUT: Duration = Duration::from_millis(1_500);
/// How long the fetch of a peer source may take in all.
pub const SOURCE_DEADLINE: Duration = Duration::from_secs(10);
/// The largest response a peer source may give.
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Refuse an HTTPS source before the node starts, naming it (the reference fetches it).
pub fn check_sources(sources: &[String]) -> Result<(), SeedError> {
    match sources.iter().find(|source| is_https(source)) {
        Some(source) => Err(source_error(
            source,
            "HTTPS sources are not supported; use plain HTTP",
        )),
        None => Ok(()),
    }
}

fn is_https(source: &str) -> bool {
    source
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

fn source_error(source: &str, reason: impl Into<String>) -> SeedError {
    SeedError::Source {
        source_name: source.to_owned(),
        reason: reason.into(),
    }
}

/// The peers of the first source in `sources`: none without a source, an error when it cannot be
/// read.
pub async fn load_sources(sources: &[String]) -> Result<Vec<PeerAddress>, SeedError> {
    let Some(source) = sources.first() else {
        return Ok(Vec::new());
    };
    let value = read_source(source).await?;
    parse_peers(&value).ok_or_else(|| source_error(source, "not a list of peers"))
}

/// The JSON value `source` holds: read from a local file when it is a path, else fetched by a
/// plain HTTP `GET`.
async fn read_source(source: &str) -> Result<Value, SeedError> {
    let text = if source.starts_with('/') {
        read_file(source).map_err(|e| source_error(source, e.to_string()))?
    } else {
        heartwood_kernel::debug!("GET {source}");
        http_get(source, SOURCE_DEADLINE)
            .await
            .map_err(|e| source_error(source, e))?
    };
    let mut value: Value =
        serde_json::from_slice(&text).map_err(|e| source_error(source, e.to_string()))?;
    // A JSON text that holds JSON text is read again, as the reference reads a body.
    if let Value::String(inner) = &value {
        value = serde_json::from_str(inner).map_err(|e| source_error(source, e.to_string()))?;
    }
    Ok(value)
}

/// The bytes of the file at `path`, an error when there are more than [`MAX_SOURCE_BYTES`].
fn read_file(path: &str) -> io::Result<Vec<u8>> {
    let mut text = Vec::new();
    let cap = u64::try_from(MAX_SOURCE_BYTES).unwrap_or(u64::MAX);
    File::open(path)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut text)?;
    if text.len() > MAX_SOURCE_BYTES {
        return Err(io::Error::other("the file is too large"));
    }
    Ok(text)
}

/// The address of a list entry: an address as text and a port (a number, or decimal text) that
/// fits one.
fn parse_address(entry: &Value) -> Option<PeerAddress> {
    let port = match entry.get("port")? {
        Value::String(text) => text.parse().ok()?,
        port => u16::try_from(port.as_u64()?).ok()?,
    };
    let ip = entry.get("ip")?.as_str()?.to_owned();
    Some(PeerAddress { ip, port })
}

/// The most peers read from one source's list: the first entries that parse. A source that lists
/// more is read as far as this and no further, so that one reply cannot grow the seed list (and the
/// merge below) without bound.
pub const MAX_SOURCE_PEERS: usize = 256;

/// The peers of a source's list, by address alone: the first [`MAX_SOURCE_PEERS`] entries with an
/// address as text and a port that fits one. `None` when the value is not a list.
pub fn parse_peers(value: &Value) -> Option<Vec<PeerAddress>> {
    Some(
        (value.as_array()?.iter())
            .filter_map(parse_address)
            .take(MAX_SOURCE_PEERS)
            .collect(),
    )
}

/// The seeds: `list`, then the peers of the sources whose IP no seed before them has, in order.
pub fn merge_seeds(list: &[PeerAddress], from_sources: &[PeerAddress]) -> Vec<PeerAddress> {
    let mut seeds = list.to_vec();
    for peer in from_sources {
        if !seeds.iter().any(|seed| seed.ip == peer.ip) {
            seeds.push(peer.clone());
        }
    }
    seeds
}

/// A seed entry: where a node is expected and, when it is known, the id of the key it must prove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedEntry {
    /// The address and port.
    pub address: PeerAddress,
    /// The id of the node expected at the address. A release's seeds and a fetched list always
    /// have one; an operator's peer given by address alone has none, and is dialled without a pin.
    pub node_id: Option<NodeId>,
}

impl SeedEntry {
    /// An entry with an id.
    pub fn pinned(ip: impl Into<String>, port: u16, node_id: NodeId) -> SeedEntry {
        SeedEntry {
            address: PeerAddress {
                ip: ip.into(),
                port,
            },
            node_id: Some(node_id),
        }
    }
}

/// Whether an entry of a list must name a node id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ids {
    /// A release's seeds and a fetched list: an entry without a valid `nodeId` is left out, since a
    /// hint that names no key authenticates nobody.
    Required,
    /// An operator's own list: a `nodeId` is read when there is one, and an entry without one is an
    /// address to dial unpinned. A `nodeId` that is not 64 lowercase hexadecimal digits leaves the
    /// entry out in both cases: a typo in an id must not turn a pinned peer into an unpinned one.
    Optional,
}

/// The entries of a list: every entry with an address as text and a port (a number, or decimal
/// text) that fits one, and a `nodeId` as [`Ids`] says. `None` when the value is not a list.
pub fn parse_entries(value: &Value, ids: Ids) -> Option<Vec<SeedEntry>> {
    let entry = |entry: &Value| {
        let address = parse_address(entry)?;
        let node_id = match (entry.get("nodeId"), ids) {
            (Some(text), _) => Some(NodeId::from_hex(text.as_str()?)?),
            (None, Ids::Optional) => None,
            (None, Ids::Required) => return None,
        };
        Some(SeedEntry { address, node_id })
    };
    Some(value.as_array()?.iter().filter_map(entry).collect())
}

/// The body of a plain HTTP `GET` of `url` within `deadline`; an error for a response of 400 or
/// more, as the reference's helper rejects it.
async fn http_get(url: &str, deadline: Duration) -> Result<Vec<u8>, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("only plain HTTP URLs are fetched")?;
    let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
    let default_port = !authority.contains(':') || authority.ends_with(']');
    let target = format!("{authority}{}", if default_port { ":80" } else { "" });
    let request =
        format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\nAccept: application/json\r\n\r\n");
    let exchange = exchange(&target, &request, MAX_SOURCE_BYTES, HTTP_TIMEOUT, false);
    let response = timeout(deadline, exchange)
        .await
        .map_err(|_| "timed out")??;
    match status_code(&response) {
        Some(status) if status < 400 => {
            let at = response.windows(4).position(|w| w == b"\r\n\r\n");
            Ok(at
                .and_then(|at| response.get(at.saturating_add(4)..))
                .unwrap_or_default()
                .to_vec())
        }
        Some(status) => Err(format!("the server answered {status}")),
        None => Err("the response is not HTTP".to_owned()),
    }
}

/// `step` within `wait`, its failure as text.
async fn within<T>(wait: Duration, step: impl Future<Output = io::Result<T>>) -> Result<T, String> {
    timeout(wait, step)
        .await
        .map_err(|_| "timed out".to_owned())?
        .map_err(|e| e.to_string())
}

/// Connect to `target`, send `request` and read the response to its end, or only its first line
/// when `status_only` (at most `max` bytes), each step within `wait`.
async fn exchange(
    target: &str,
    request: &str,
    max: usize,
    wait: Duration,
    status_only: bool,
) -> Result<Vec<u8>, String> {
    let stream = within(wait, TcpStream::connect(target)).await?;
    talk(stream, request, max, wait, status_only).await
}

/// [`exchange`] over a connected `stream`.
async fn talk(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    request: &str,
    max: usize,
    wait: Duration,
    status_only: bool,
) -> Result<Vec<u8>, String> {
    within(wait, stream.write_all(request.as_bytes())).await?;
    let (mut response, mut chunk) = (Vec::new(), [0u8; 8192]);
    loop {
        let read = within(wait, stream.read(&mut chunk)).await?;
        let part = chunk.get(..read).unwrap_or_default();
        if part.is_empty() {
            return Ok(response);
        }
        if response.len().saturating_add(part.len()) > max {
            return Err("the response is too large".to_owned());
        }
        response.extend_from_slice(part);
        if status_only && response.windows(2).any(|w| w == b"\r\n") {
            return Ok(response);
        }
    }
}

/// The status code of the status line `HTTP/1.x NNN ...`.
fn status_code(response: &[u8]) -> Option<u16> {
    let line = response.split(|&b| b == b'\r' || b == b'\n').next()?;
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    parts
        .next()
        .filter(|version| version.starts_with("HTTP/"))?;
    parts.next().filter(|code| code.len() == 3)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn peer(ip: &str, port: u16) -> PeerAddress {
        PeerAddress {
            ip: ip.to_owned(),
            port,
        }
    }

    #[test]
    fn source_lists_and_seeds_merge_by_ip() {
        let parsed = parse_peers(&json!([
            {"ip": "192.0.2.1", "port": 4002},
            {"ip": "192.0.2.2", "port": "4003"},
            {"ip": "192.0.2.3", "port": 70000},
            {"ip": 5, "port": 4002},
            {"port": 4002},
        ]))
        .unwrap();
        assert_eq!(parsed, [peer("192.0.2.1", 4002), peer("192.0.2.2", 4003)]);
        assert!(parse_peers(&json!({"list": []})).is_none());
        let list = [peer("192.0.2.1", 4000)];
        let merged = merge_seeds(
            &list,
            &[parsed[0].clone(), parsed[1].clone(), parsed[1].clone()],
        );
        assert_eq!(merged, [peer("192.0.2.1", 4000), peer("192.0.2.2", 4003)]);
    }

    #[test]
    fn a_source_is_read_as_far_as_the_cap_and_no_further() {
        let long: Vec<Value> = (0..1_000_u32)
            .map(|n| json!({"ip": format!("10.0.{}.{}", n / 250, n % 250 + 1), "port": 27668}))
            .collect();
        let parsed = parse_peers(&Value::Array(long)).unwrap();
        assert_eq!(parsed.len(), MAX_SOURCE_PEERS);
        assert_eq!(parsed[0], peer("10.0.0.1", 27668));
    }

    #[tokio::test]
    async fn a_source_that_trickles_is_given_up_at_its_deadline() {
        let server = tokio::net::TcpListener::bind("127.22.0.1:0").await.unwrap();
        let url = format!("http://{}/peers", server.local_addr().unwrap());
        // A byte every 300 ms, well within each read's timeout, for 4 s.
        tokio::spawn(async move {
            let (mut socket, _) = server.accept().await.unwrap();
            for _ in 0..13 {
                if socket.write_all(b"H").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
        let started = tokio::time::Instant::now();
        let fetched = http_get(&url, Duration::from_secs(1)).await;
        assert_eq!(fetched, Err("timed out".to_owned()));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    /// A local file of `size` bytes: a valid peer list, then blanks.
    fn source_file(name: &str, size: usize) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("heartwood-seeds-{}-{name}", std::process::id()));
        let mut text = br#"[{"ip": "192.0.2.1", "port": 4002}]"#.to_vec();
        text.resize(size, b' ');
        std::fs::write(&path, text).unwrap();
        path
    }

    #[tokio::test]
    async fn a_local_source_over_the_cap_is_refused() {
        let at_cap = source_file("at-cap", MAX_SOURCE_BYTES);
        let over = source_file("over", MAX_SOURCE_BYTES + 1);
        let read = |path: &std::path::Path| {
            let source = path.to_string_lossy().into_owned();
            async move { load_sources(&[source]).await }
        };
        let (held, refused) = (read(&at_cap).await, read(&over).await);
        let _ = (std::fs::remove_file(&at_cap), std::fs::remove_file(&over));
        assert_eq!(held.unwrap(), [peer("192.0.2.1", 4002)]);
        let reason = refused.unwrap_err().to_string();
        assert!(reason.contains("too large"), "{reason}");
    }

    fn id(n: u8) -> NodeId {
        NodeId([n; 32])
    }

    fn entry(ip: &str, port: u16, n: u8) -> SeedEntry {
        SeedEntry::pinned(ip, port, id(n))
    }

    #[test]
    fn a_seed_list_with_ids_is_read_as_entries_and_a_missing_or_bad_id_is_told_apart() {
        let list = json!([
            {"ip": "192.0.2.1", "port": 7668, "nodeId": id(1).to_hex()},
            {"ip": "192.0.2.2", "port": "7668"},
            {"ip": "192.0.2.3", "port": 7668, "nodeId": id(0xab).to_hex().to_uppercase()},
            {"ip": "192.0.2.4", "port": 7668, "nodeId": "ab"},
            {"ip": "192.0.2.5", "port": 7668, "nodeId": 5},
            {"ip": "192.0.2.6", "port": 70000, "nodeId": id(6).to_hex()},
            {"port": 7668, "nodeId": id(7).to_hex()},
        ]);
        // A release's list and a fetched one: an entry names its node.
        assert_eq!(
            parse_entries(&list, Ids::Required).unwrap(),
            [entry("192.0.2.1", 7668, 1)]
        );
        // An operator's list: an address alone is dialled unpinned; a wrong id is no entry at all.
        let optional = parse_entries(&list, Ids::Optional).unwrap();
        assert_eq!(optional.len(), 2);
        assert_eq!(optional[1].node_id, None);
        assert_eq!(optional[1].address, peer("192.0.2.2", 7668));
        assert!(parse_entries(&json!({"list": []}), Ids::Required).is_none());
        // The id-less reader of the earlier form is unchanged and ignores the ids.
        assert_eq!(parse_peers(&list).unwrap().len(), 5);
    }

    #[test]
    fn https_sources_are_refused_and_responses_parsed() {
        assert!(check_sources(&["/etc/peers.json".into(), "http://192.0.2.1/p".into()]).is_ok());
        let refused = check_sources(&["http://a".into(), "HTTPS://b/peers".into()]);
        assert!(
            matches!(&refused, Err(SeedError::Source { source_name, .. }) if source_name == "HTTPS://b/peers")
        );
        // It advises only what `peers.json` accepts: a path is not a URI there.
        let reason = refused.unwrap_err().to_string();
        assert!(reason.ends_with("use plain HTTP"), "{reason}");
        assert_eq!(status_code(b"HTTP/1.0 404 Not Found\r\n"), Some(404));
        assert_eq!(status_code(b"SSH-2.0\r\n"), None);
        assert_eq!(status_code(b"HTTP/1.1 20 OK\r\n"), None);
    }
}
