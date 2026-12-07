//! The seed refresh: the one place in the node where a web PKI client exists. A release lists seed
//! entries (an address and a node id each); this module refreshes the list over HTTPS from the
//! project's site when it is reachable, with a TLS configuration of its own, outside every
//! consensus and peer-to-peer crate.
//!
//! Its output is hints only: an address and a node id, each authenticated by the node key when a
//! connection is made. A fetched list can add hints (`merge_hints`); it never removes or replaces
//! an entry the release or the operator pinned (nor moves a pinned node id to another address), and an entry without a valid node id is left out,
//! since a hint that names no key authenticates nobody. The reply is read as bytes, bounded in
//! size and in time, and judged as a plain HTTP/1.0 answer of status 200 whose body is a JSON list
//! of `{ip, port, nodeId}` entries. Text that comes from outside (the fetcher's errors) goes
//! through the logger's escape before it is shown.
//!
//! The stream the request runs on comes from a [`Connect`]: the node's is [`web::connect`], TCP to
//! the host with the web PKI TLS configuration of [`web`] over it (the roots bundled in the `webpki-roots`
//! crate); the tests give the exchange an in-memory stream. A
//! development network never calls this module (it fetches nothing from the web); the caller
//! decides.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use heartwood_p2p::node_id::NodeId;
use heartwood_p2p::seeds::{Ids, SeedEntry, parse_entries};
use heartwood_p2p::transport::Stream;
use heartwood_p2p_wire::replies::PeerAddress;

use crate::app::transport::{KnownIds, Source};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

pub mod web;

/// The most entries a fetched list adds.
pub const MAX_HINTS: usize = 256;

/// The most hints a fetched list gives for one subnet: a /24 of IPv4, a /48 of IPv6 (an
/// IPv4-mapped address counts in its /24). A list that crowds one subnet gives the first of them.
pub const MAX_PER_SUBNET: usize = 2;

/// The subnet of `ip` that [`MAX_PER_SUBNET`] counts in: the first 24 bits of an IPv4 address, the
/// first 48 of an IPv6 one, with the family.
fn subnet_of(ip: IpAddr) -> (bool, u64) {
    match ip.to_canonical() {
        IpAddr::V4(ip) => (false, u64::from(u32::from(ip) >> 8)),
        IpAddr::V6(ip) => (
            true,
            u64::try_from(u128::from(ip) >> 80).unwrap_or(u64::MAX),
        ),
    }
}

/// The largest reply read, headers and body: a list of 256 entries is far below it.
pub const MAX_REPLY_BYTES: usize = 256 * 1024;

/// How long the connection (TCP and TLS) may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the site may stay silent between two reads of its answer.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the whole fetch may take, from the first connection step to the last byte.
pub const DEADLINE: Duration = Duration::from_secs(20);

/// One seed hint: where to dial and the node id the peer must prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedHint {
    /// The seed's address.
    pub address: SocketAddr,
    /// The node id the seed's key must hash to.
    pub node_id: [u8; 32],
}

impl SeedHint {
    /// The hint of a seed entry: its address must be an IP address and port, and it must name a
    /// node id.
    pub fn of_entry(entry: &SeedEntry) -> Option<SeedHint> {
        let ip: IpAddr = entry.address.ip.parse().ok()?;
        let NodeId(node_id) = entry.node_id?;
        Some(SeedHint {
            address: SocketAddr::new(ip.to_canonical(), entry.address.port),
            node_id,
        })
    }
}

/// The refresh failed; the node goes on with the list it has.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SeedRefreshError {
    /// The URL is not an `https://` URL with a host the refresh can name.
    #[error("the seed list URL is not an https:// URL: {0}")]
    Url(String),
    /// The site could not be reached or its answer is not a seed list.
    #[error("the seed list could not be fetched: {0}")]
    Fetch(String),
}

fn fetch_error(why: impl std::fmt::Display) -> SeedRefreshError {
    let text = why.to_string();
    SeedRefreshError::Fetch(heartwood_logger::format::escape(&text).into_owned())
}

/// Where an `https://` URL points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The host name, as the certificate is checked against.
    pub host: String,
    /// The port: 443 unless the URL gives one.
    pub port: u16,
    /// The path and query, starting with `/`.
    pub path: String,
}

impl Target {
    /// The target of `url`: `https://host[:port][/path]`, no user information, no fragment, a host
    /// of letters, digits, dots and hyphens (an IP literal is not a web PKI name here).
    pub fn parse(url: &str) -> Result<Target, SeedRefreshError> {
        let refuse = || SeedRefreshError::Url(heartwood_logger::format::escape(url).into_owned());
        let scheme = url.get(..8).filter(|s| s.eq_ignore_ascii_case("https://"));
        let rest = scheme.and_then(|_| url.get(8..)).ok_or_else(refuse)?;
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        if path.contains(['#', ' ', '\r', '\n']) || authority.contains('@') {
            return Err(refuse());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().map_err(|_| refuse())?),
            None => (authority, 443),
        };
        let name = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
        let valid = !host.is_empty() && host.chars().all(name) && !host.starts_with(['.', '-']);
        let literal = host.parse::<IpAddr>().is_ok();
        if !valid || literal || port == 0 {
            return Err(refuse());
        }
        Ok(Target {
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }

    /// The request: an HTTP/1.0 `GET`, so the answer is never chunked and ends at the close.
    pub fn request(&self) -> String {
        format!(
            "GET {} HTTP/1.0\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: heartwood\r\n\r\n",
            self.path, self.host
        )
    }
}

/// What opens the stream of a fetch: a byte stream to `target`, already carrying whatever
/// protection the caller means it to ([`web::connect`] runs TLS over TCP).
pub type Connect = Box<
    dyn Fn(Target) -> Pin<Box<dyn Future<Output = std::io::Result<Box<dyn Stream>>> + Send>>
        + Send
        + Sync,
>;

/// The hints in the reply `reply` (status line, headers, body): a status of 200, a body of at
/// most [`MAX_REPLY_BYTES`] that is a JSON list; the entries that name an IP address, a port and a
/// valid node id, the first [`MAX_HINTS`] of them, each once, and at most [`MAX_PER_SUBNET`] for
/// any one subnet (the first of the list).
pub fn parse_reply(reply: &[u8]) -> Result<Vec<SeedHint>, SeedRefreshError> {
    let end = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| fetch_error("the answer is not HTTP"))?;
    let head = reply.get(..end).unwrap_or_default();
    let line = head.split(|byte| *byte == b'\r').next().unwrap_or_default();
    let line = std::str::from_utf8(line).map_err(|_| fetch_error("the answer is not HTTP"))?;
    let mut parts = line.split(' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(fetch_error("the answer is not HTTP"));
    }
    match parts.next() {
        Some("200") => {}
        Some(status) => return Err(fetch_error(format!("the site answered {status}"))),
        None => return Err(fetch_error("the answer is not HTTP")),
    }
    let body = reply.get(end.saturating_add(4)..).unwrap_or_default();
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| fetch_error("the answer is not a JSON list"))?;
    let entries = parse_entries(&value, Ids::Required)
        .ok_or_else(|| fetch_error("the answer is not a list of seeds"))?;
    let mut hints: Vec<SeedHint> = Vec::new();
    for hint in entries.iter().filter_map(SeedHint::of_entry) {
        let known = |h: &SeedHint| h.address == hint.address || h.node_id == hint.node_id;
        let subnet = subnet_of(hint.address.ip());
        let crowded = hints
            .iter()
            .filter(|h| subnet_of(h.address.ip()) == subnet)
            .count()
            >= MAX_PER_SUBNET;
        if hints.len() < MAX_HINTS && !hints.iter().any(known) && !crowded {
            hints.push(hint);
        }
    }
    Ok(hints)
}

/// Send the request for `target` on `stream` and read the reply, at most [`MAX_REPLY_BYTES`]
/// (a longer one is refused as soon as it passes the limit), to the end of the stream, the site
/// never silent for more than [`READ_TIMEOUT`] between two reads.
pub async fn exchange(
    mut stream: Box<dyn Stream>,
    target: &Target,
) -> Result<Vec<u8>, SeedRefreshError> {
    stream
        .write_all(target.request().as_bytes())
        .await
        .map_err(fetch_error)?;
    stream.flush().await.map_err(fetch_error)?;
    let mut reply = Vec::new();
    let mut chunk = [0u8; 8 * 1024];
    loop {
        let read = timeout(READ_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| fetch_error("timed out"))?
            .map_err(fetch_error)?;
        if read == 0 {
            break;
        }
        reply.extend_from_slice(chunk.get(..read).unwrap_or_default());
        if reply.len() > MAX_REPLY_BYTES {
            return Err(fetch_error("the answer is too large"));
        }
    }
    Ok(reply)
}

/// Fetch the seed list at `url` (HTTPS only) over the stream `connect` opens, within [`DEADLINE`].
pub async fn fetch_with(connect: &Connect, url: &str) -> Result<Vec<SeedHint>, SeedRefreshError> {
    let target = Target::parse(url)?;
    let run = async {
        let opened = timeout(CONNECT_TIMEOUT, connect(target.clone()));
        let stream = opened.await.map_err(|_| fetch_error("timed out"))?;
        let stream = stream.map_err(fetch_error)?;
        exchange(stream, &target).await
    };
    let reply = timeout(DEADLINE, run)
        .await
        .map_err(|_| fetch_error("timed out"))??;
    parse_reply(&reply)
}

/// How a fetched hint stands against the entries the node already holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Neither its address nor its node id is held: the hint can be added.
    New,
    /// Its address is held (under this id or another, or under none): the hint adds nothing.
    HeldAddress,
    /// It names a node id that is pinned at another address: the pinned address stays the only
    /// one used for that node, and the hint is dropped.
    PinnedNode,
}

/// The one rule for a fetched `hint`, applied by `merge_hints` and [`add_hints`] alike. `held`
/// is every entry the node holds, as an IP address and the node id pinned for it, when it has one.
/// A node id pinned at an address other than the hint's puts the hint aside, even when the hint's
/// own address is held, so that a fetched list never moves a pinned node. An address is the IP
/// address, as the node's ids are kept per IP address ([`KnownIds`]).
pub fn standing(held: &[(IpAddr, Option<[u8; 32]>)], hint: &SeedHint) -> Standing {
    let ip = hint.address.ip().to_canonical();
    let canonical = |a: &IpAddr| a.to_canonical();
    if held
        .iter()
        .any(|(a, id)| *id == Some(hint.node_id) && canonical(a) != ip)
    {
        Standing::PinnedNode
    } else if held.iter().any(|(a, _)| canonical(a) == ip) {
        Standing::HeldAddress
    } else {
        Standing::New
    }
}

/// The hints for a start: the entries `pinned` (the release's seeds, then the operator's peers
/// that name a node id), then the entries of `fetched` that [`standing`] finds new against every
/// entry before them. A fetched list can add, and cannot change what was pinned.
#[cfg(test)]
pub fn merge_hints(pinned: &[SeedHint], fetched: &[SeedHint]) -> Vec<SeedHint> {
    let mut merged: Vec<SeedHint> = pinned.to_vec();
    let mut held: Vec<(IpAddr, Option<[u8; 32]>)> = merged
        .iter()
        .map(|h| (h.address.ip(), Some(h.node_id)))
        .collect();
    for hint in fetched {
        if standing(&held, hint) == Standing::New {
            held.push((hint.address.ip(), Some(hint.node_id)));
            merged.push(*hint);
        }
    }
    merged
}

/// Add the fetched `hints` to the node's seeds, by the rule of [`standing`]. A hint that is new
/// joins `seeds`, and the node id it names is only learned ([`KnownIds::learn`]), as it is for an
/// address the node held already: kept when nothing else names the address, dropped when a dial
/// pinned to it fails, never the standing of an entry of the node's own lists. A hint that names a
/// pinned node id at another address is dropped. Nothing already there is removed or changed. The
/// number of seeds added.
pub fn add_hints(seeds: &mut Vec<PeerAddress>, known: &KnownIds, hints: &[SeedHint]) -> usize {
    let mut held: Vec<(IpAddr, Option<[u8; 32]>)> = seeds
        .iter()
        .filter_map(|seed| seed.ip.parse::<IpAddr>().ok())
        .map(|ip| match known.get(ip) {
            Some((NodeId(id), Source::Listed)) => (ip, Some(id)),
            _ => (ip, None),
        })
        .collect();
    let mut added = 0;
    for hint in hints {
        match standing(&held, hint) {
            Standing::PinnedNode => {}
            Standing::HeldAddress => {
                // An address the node already holds: the id a fetched list names for it is
                // learned, so that it never pins an address the operator listed without an id
                // for good, and goes when a dial pinned to it fails.
                known.learn(hint.address.ip(), NodeId(hint.node_id));
            }
            Standing::New => {
                known.learn(hint.address.ip(), NodeId(hint.node_id));
                held.push((hint.address.ip(), Some(hint.node_id)));
                seeds.push(PeerAddress {
                    ip: hint.address.ip().to_string(),
                    port: hint.address.port(),
                });
                added += 1;
            }
        }
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "11111111111111111111111111111111111111111111111111111111111111aa";
    const B: &str = "22222222222222222222222222222222222222222222222222222222222222bb";

    fn id(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn reply(body: &str) -> Vec<u8> {
        format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn a_list_of_entries_with_ids_gives_hints() {
        let body = format!(
            r#"[{{"ip":"203.0.113.5","port":7668,"nodeId":"{A}"}},{{"ip":"198.51.100.9","port":"7668","nodeId":"{B}"}}]"#
        );
        let hints = parse_reply(&reply(&body)).unwrap();
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].address, "203.0.113.5:7668".parse().unwrap());
        assert_eq!(hints[1].address.port(), 7668);
        assert_eq!(hints[0].node_id, NodeId::from_hex(A).unwrap().0);
    }

    #[test]
    fn an_entry_without_a_node_id_or_with_a_host_name_is_left_out() {
        let body = format!(
            r#"[{{"ip":"203.0.113.5","port":7668}},{{"ip":"seed.example","port":7668,"nodeId":"{A}"}},{{"ip":"203.0.113.6","port":7668,"nodeId":"{B}"}}]"#
        );
        let hints = parse_reply(&reply(&body)).unwrap();
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].address.ip().to_string(), "203.0.113.6");
    }

    #[test]
    fn one_node_or_one_address_is_listed_once_and_the_list_is_capped() {
        let body = format!(
            r#"[{{"ip":"203.0.113.5","port":7668,"nodeId":"{A}"}},{{"ip":"203.0.113.7","port":7668,"nodeId":"{A}"}},{{"ip":"203.0.113.5","port":7668,"nodeId":"{B}"}}]"#
        );
        assert_eq!(parse_reply(&reply(&body)).unwrap().len(), 1);
        // Each in a subnet of its own, so that only the count caps the list.
        let many: Vec<String> = (0..300u32)
            .map(|n| {
                let id = format!("{n:064x}");
                format!(
                    r#"{{"ip":"203.{}.{}.1","port":7668,"nodeId":"{id}"}}"#,
                    n / 200,
                    n % 200 + 1
                )
            })
            .collect();
        let body = format!("[{}]", many.join(","));
        assert_eq!(parse_reply(&reply(&body)).unwrap().len(), MAX_HINTS);
    }

    #[test]
    fn a_list_gives_at_most_two_hints_for_one_subnet() {
        let entry =
            |ip: &str, n: u32| format!(r#"{{"ip":"{ip}","port":7668,"nodeId":"{n:064x}"}}"#);
        // Forty nodes of one /24: the first two are taken. A /24 beside it has its own two.
        let mut entries: Vec<String> = (1..=40)
            .map(|n| entry(&format!("203.0.113.{n}"), n))
            .collect();
        entries.extend((1..=3).map(|n| entry(&format!("203.0.114.{n}"), 100 + n)));
        let hints = parse_reply(&reply(&format!("[{}]", entries.join(",")))).unwrap();
        let in_subnet = |prefix: &str| {
            hints
                .iter()
                .filter(|hint| hint.address.ip().to_string().starts_with(prefix))
                .count()
        };
        assert_eq!(in_subnet("203.0.113."), 2);
        assert_eq!(in_subnet("203.0.114."), 2);
        assert_eq!(hints[0].address.ip().to_string(), "203.0.113.1");
        assert_eq!(hints[1].address.ip().to_string(), "203.0.113.2");
        // A /48 of IPv6 is the subnet there, and an IPv4-mapped address counts in its /24.
        let mut entries: Vec<String> = (1..=5)
            .map(|n| entry(&format!("2001:db8:1::{n:x}"), n))
            .collect();
        entries.push(entry("2001:db8:2::1", 9));
        entries.extend((1..=3).map(|n| entry(&format!("::ffff:198.51.100.{n}"), 20 + n)));
        let hints = parse_reply(&reply(&format!("[{}]", entries.join(",")))).unwrap();
        let in_v6 = hints
            .iter()
            .filter(|hint| hint.address.ip().to_string().starts_with("2001:db8:1:"))
            .count();
        assert_eq!(in_v6, 2);
        assert_eq!(
            hints
                .iter()
                .filter(|hint| hint.address.ip().to_string().starts_with("2001:db8:2:"))
                .count(),
            1
        );
        assert_eq!(
            hints
                .iter()
                .filter(|hint| hint.address.ip().to_string().starts_with("198.51.100."))
                .count(),
            2
        );
    }

    #[test]
    fn only_a_status_of_200_is_taken() {
        let moved = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.invalid/\r\n\r\n";
        assert_eq!(
            parse_reply(moved).unwrap_err().to_string(),
            "the seed list could not be fetched: the site answered 301"
        );
    }

    #[test]
    fn a_fetched_list_never_removes_a_release_seed() {
        let pinned = [
            SeedHint {
                address: "203.0.113.5:7668".parse().unwrap(),
                node_id: id(1),
            },
            SeedHint {
                address: "203.0.113.6:7668".parse().unwrap(),
                node_id: id(2),
            },
        ];
        // A list that names neither pinned seed, and an empty one: both seeds stay, in order.
        let other = [SeedHint {
            address: "203.0.113.9:7668".parse().unwrap(),
            node_id: id(3),
        }];
        let merged = merge_hints(&pinned, &other);
        assert_eq!(merged[..2], pinned);
        assert_eq!(merged.len(), 3);
        assert_eq!(merge_hints(&pinned, &[]), pinned);
        // The node's seeds and ids: the fetched list adds only.
        let mut seeds: Vec<PeerAddress> = pinned
            .iter()
            .map(|h| PeerAddress {
                ip: h.address.ip().to_string(),
                port: h.address.port(),
            })
            .collect();
        let known = KnownIds::new();
        for h in &pinned {
            known.list(h.address.ip(), NodeId(h.node_id));
        }
        assert_eq!(add_hints(&mut seeds, &known, &other), 1);
        assert_eq!(seeds.len(), 3);
        assert_eq!(seeds[0].ip, "203.0.113.5");
        assert_eq!(seeds[1].ip, "203.0.113.6");
    }

    #[test]
    fn a_fetched_list_adds_hints_and_never_changes_a_pinned_one() {
        let pinned = [SeedHint {
            address: "203.0.113.5:7668".parse().unwrap(),
            node_id: id(1),
        }];
        let fetched = [
            // The same address under another id: the pinned id stays.
            SeedHint {
                address: "203.0.113.5:7668".parse().unwrap(),
                node_id: id(9),
            },
            // The same id at another address: the pinned address stays.
            SeedHint {
                address: "203.0.113.77:7668".parse().unwrap(),
                node_id: id(1),
            },
            SeedHint {
                address: "203.0.113.6:7668".parse().unwrap(),
                node_id: id(2),
            },
        ];
        let merged = merge_hints(&pinned, &fetched);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0], pinned[0]);
        assert_eq!(merged[1], fetched[2]);
        assert_eq!(merge_hints(&pinned, &[]), pinned);
    }

    #[test]
    fn the_url_is_https_with_a_name_a_port_and_a_path() {
        let t = Target::parse("https://iceroot.com/seeds.json").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("iceroot.com", 443, "/seeds.json")
        );
        let t = Target::parse("HTTPS://Seeds.Example.org:8443?a=1").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("seeds.example.org", 8443, "/?a=1")
        );
        assert_eq!(Target::parse("https://example.org").unwrap().path, "/");
        for refused in [
            "http://example.org/",
            "ftp://example.org/",
            "https://",
            "https://user@example.org/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://example.org:0/",
            "https://example.org:x/",
            "https://example.org/a b",
            "https://example.org/a#b",
            "https://-example.org/",
            "example.org",
        ] {
            assert!(
                matches!(Target::parse(refused), Err(SeedRefreshError::Url(_))),
                "{refused}"
            );
        }
    }

    #[test]
    fn an_error_text_from_outside_is_escaped() {
        let error = fetch_error("bad\nline\u{1b}[31m");
        assert!(!error.to_string().contains('\n'));
        assert!(!error.to_string().contains('\u{1b}'));
    }

    fn served(reply: Vec<u8>) -> Connect {
        Box::new(move |_target| {
            let reply = reply.clone();
            Box::pin(async move {
                let (near, mut far) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut request = vec![0u8; 512];
                    let _ = tokio::io::AsyncReadExt::read(&mut far, &mut request).await;
                    let _ = far.write_all(&reply).await;
                    let _ = far.shutdown().await;
                });
                Ok(Box::new(near) as Box<dyn Stream>)
            })
        })
    }

    #[tokio::test]
    async fn a_fetch_sends_a_get_and_reads_the_list() {
        let body = format!(r#"[{{"ip":"203.0.113.5","port":7668,"nodeId":"{A}"}}]"#);
        let connect = served(reply(&body));
        let hints = fetch_with(&connect, "https://iceroot.example/seeds.json")
            .await
            .unwrap();
        assert_eq!(hints.len(), 1);
        let (near, mut far) = tokio::io::duplex(1024);
        let target = Target::parse("https://iceroot.example/seeds.json").unwrap();
        let reading = tokio::spawn(async move {
            let mut got = vec![0u8; 512];
            let n = tokio::io::AsyncReadExt::read(&mut far, &mut got)
                .await
                .unwrap();
            got.truncate(n);
            let _ = far.write_all(b"HTTP/1.0 200 OK\r\n\r\n[]").await;
            let _ = far.shutdown().await;
            got
        });
        exchange(Box::new(near), &target).await.unwrap();
        let sent = String::from_utf8(reading.await.unwrap()).unwrap();
        assert!(
            sent.starts_with("GET /seeds.json HTTP/1.0\r\nHost: iceroot.example\r\n"),
            "{sent}"
        );
    }

    /// A valid hint list of `count` distinct entries, as the body of a 200 reply.
    fn list_of(count: u32) -> String {
        let entries: Vec<String> = (0..count)
            .map(|n| {
                format!(
                    r#"{{"ip":"10.{}.{}.1","port":7668,"nodeId":"{n:064x}"}}"#,
                    n >> 8,
                    n & 255
                )
            })
            .collect();
        format!("[{}]", entries.join(","))
    }

    #[tokio::test]
    async fn a_valid_list_larger_than_the_cap_is_refused_and_the_release_seeds_stay() {
        let body = list_of(4000);
        let whole = reply(&body);
        assert!(whole.len() > MAX_REPLY_BYTES, "{}", whole.len());
        // Parsed as it stands, the list is good: only the size cap can refuse it.
        assert_eq!(parse_reply(&whole).unwrap().len(), MAX_HINTS);
        let connect = served(whole);
        let error = fetch_with(&connect, "https://iceroot.example/seeds.json")
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the seed list could not be fetched: the answer is too large"
        );
        let pinned = [SeedHint {
            address: "203.0.113.5:7668".parse().unwrap(),
            node_id: id(1),
        }];
        // The node goes on with what it has: a failed fetch leaves the release seeds as they were.
        assert_eq!(merge_hints(&pinned, &[]), pinned);
    }

    #[tokio::test]
    async fn a_reply_of_exactly_the_cap_is_read_and_one_byte_more_is_not() {
        let mut body = list_of(10);
        let head_len = reply("").len();
        // Blanks after a JSON list are legal; they bring the whole reply to the cap.
        body.push_str(&" ".repeat(MAX_REPLY_BYTES - head_len - body.len()));
        let at_cap = reply(&body);
        assert_eq!(at_cap.len(), MAX_REPLY_BYTES);
        let hints = fetch_with(&served(at_cap), "https://iceroot.example/seeds.json")
            .await
            .unwrap();
        assert_eq!(hints.len(), 10);
        body.push(' ');
        let error = fetch_with(&served(reply(&body)), "https://iceroot.example/seeds.json")
            .await
            .unwrap_err();
        assert!(
            error.to_string().ends_with("the answer is too large"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let inner = served(
            b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/seeds.json\r\n\r\n"
                .to_vec(),
        );
        let connect: Connect = Box::new(move |target| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            inner(target)
        });
        let error = fetch_with(&connect, "https://iceroot.example/seeds.json")
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the seed list could not be fetched: the site answered 302"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_site_that_says_nothing_ends_at_the_deadline() {
        let connect: Connect = Box::new(|_| {
            Box::pin(async {
                let (near, far) = tokio::io::duplex(64);
                // The far end stays open and silent.
                std::mem::forget(far);
                Ok(Box::new(near) as Box<dyn Stream>)
            })
        });
        let error = fetch_with(&connect, "https://iceroot.example/")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    #[tokio::test]
    async fn a_connection_that_fails_is_a_fetch_error_and_nothing_else() {
        let connect: Connect =
            Box::new(|_| Box::pin(async { Err(std::io::Error::other("connection refused")) }));
        let error = fetch_with(&connect, "https://iceroot.example/")
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the seed list could not be fetched: connection refused"
        );
    }

    #[test]
    fn fetched_hints_join_the_seeds_and_change_nothing_that_was_there() {
        let mut seeds = vec![PeerAddress {
            ip: "203.0.113.5".into(),
            port: 7668,
        }];
        let known = KnownIds::new();
        let listed = NodeId([1; 32]);
        known.list("203.0.113.5".parse().unwrap(), listed);
        let hints = [
            // The address is a seed already, under the id the node's list names.
            SeedHint {
                address: "203.0.113.5:7668".parse().unwrap(),
                node_id: id(9),
            },
            SeedHint {
                address: "203.0.113.6:7668".parse().unwrap(),
                node_id: id(2),
            },
        ];
        assert_eq!(add_hints(&mut seeds, &known, &hints), 1);
        assert_eq!(seeds.len(), 2);
        assert_eq!(seeds[0].port, 7668);
        assert_eq!(
            known.get("203.0.113.5".parse().unwrap()),
            Some((listed, Source::Listed))
        );
        // The id of a new hint is learned, not listed: a dial pinned to it that fails drops it.
        assert_eq!(
            known.get("203.0.113.6".parse().unwrap()),
            Some((NodeId(id(2)), Source::Learned))
        );
    }

    #[test]
    fn a_fetched_id_for_an_address_the_operator_listed_without_one_is_only_learned() {
        let mut seeds = vec![PeerAddress {
            ip: "203.0.113.5".into(),
            port: 7668,
        }];
        let known = KnownIds::new();
        let hints = [SeedHint {
            address: "203.0.113.5:7668".parse().unwrap(),
            node_id: id(9),
        }];
        assert_eq!(add_hints(&mut seeds, &known, &hints), 0);
        let ip = "203.0.113.5".parse().unwrap();
        assert_eq!(known.get(ip), Some((NodeId(id(9)), Source::Learned)));
        // A dial pinned to it that fails drops it: the address is the operator's again.
        known.forget_learned(ip);
        assert_eq!(known.get(ip), None);
    }

    fn hint(address: &str, byte: u8) -> SeedHint {
        SeedHint {
            address: address.parse().unwrap(),
            node_id: id(byte),
        }
    }

    #[test]
    fn a_pinned_node_at_a_new_address_is_dropped_by_both_paths_alike() {
        let pinned = [hint("203.0.113.5:7668", 1), hint("203.0.113.6:7668", 2)];
        let fetched = [
            // Pinned node 1 offered at a new address: dropped.
            hint("203.0.113.77:7668", 1),
            // A pinned address under another id: nothing added.
            hint("203.0.113.6:7668", 9),
            // A pinned address at another port, under another id: nothing added.
            hint("203.0.113.5:9999", 8),
            // A new node at a new address: added.
            hint("203.0.113.8:7668", 3),
            // The new node again at yet another address: dropped, as it was added a line before.
            hint("203.0.113.88:7668", 3),
        ];
        let merged = merge_hints(&pinned, &fetched);

        let mut seeds: Vec<PeerAddress> = pinned
            .iter()
            .map(|h| PeerAddress {
                ip: h.address.ip().to_string(),
                port: h.address.port(),
            })
            .collect();
        let known = KnownIds::new();
        for h in &pinned {
            known.list(h.address.ip(), NodeId(h.node_id));
        }
        let added = add_hints(&mut seeds, &known, &fetched);

        // The same result in both places: the pinned entries, then the one new node.
        assert_eq!(merged, vec![pinned[0], pinned[1], fetched[3]]);
        assert_eq!(added, 1);
        let by_merge: Vec<(String, u16)> = merged
            .iter()
            .map(|h| (h.address.ip().to_string(), h.address.port()))
            .collect();
        let by_add: Vec<(String, u16)> = seeds.iter().map(|s| (s.ip.clone(), s.port)).collect();
        assert_eq!(by_merge, by_add);
        // The pinned address is still the one used for the pinned node, and the offered address
        // names no node at all.
        assert_eq!(
            known.get("203.0.113.5".parse().unwrap()),
            Some((NodeId(id(1)), Source::Listed))
        );
        assert_eq!(known.get("203.0.113.77".parse().unwrap()), None);
        assert_eq!(known.get("203.0.113.88".parse().unwrap()), None);
        assert_eq!(
            known.get("203.0.113.6".parse().unwrap()),
            Some((NodeId(id(2)), Source::Listed))
        );
    }

    #[test]
    fn a_hint_for_a_pinned_node_is_not_learned_for_an_address_held_without_an_id() {
        // The operator listed 203.0.113.5 without an id; the release pins node 1 at .6. A fetched
        // hint that gives node 1 for .5 must not tie the pinned node to the other address.
        let mut seeds = vec![
            PeerAddress {
                ip: "203.0.113.5".into(),
                port: 7668,
            },
            PeerAddress {
                ip: "203.0.113.6".into(),
                port: 7668,
            },
        ];
        let known = KnownIds::new();
        known.list("203.0.113.6".parse().unwrap(), NodeId(id(1)));
        let fetched = [hint("203.0.113.5:7668", 1)];
        assert_eq!(add_hints(&mut seeds, &known, &fetched), 0);
        assert_eq!(known.get("203.0.113.5".parse().unwrap()), None);
        let pinned = [hint("203.0.113.6:7668", 1)];
        assert_eq!(merge_hints(&pinned, &fetched), pinned);
    }

    #[test]
    fn the_standing_of_a_hint_is_new_held_or_a_pinned_node() {
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let b: IpAddr = "203.0.113.6".parse().unwrap();
        let held = [(a, Some(id(1))), (b, None)];
        assert_eq!(
            standing(&held, &hint("203.0.113.5:7668", 1)),
            Standing::HeldAddress
        );
        assert_eq!(
            standing(&held, &hint("203.0.113.5:7668", 4)),
            Standing::HeldAddress
        );
        assert_eq!(
            standing(&held, &hint("203.0.113.6:7668", 4)),
            Standing::HeldAddress
        );
        assert_eq!(
            standing(&held, &hint("203.0.113.9:7668", 1)),
            Standing::PinnedNode
        );
        assert_eq!(
            standing(&held, &hint("203.0.113.6:7668", 1)),
            Standing::PinnedNode
        );
        assert_eq!(standing(&held, &hint("203.0.113.9:7668", 4)), Standing::New);
    }
}
