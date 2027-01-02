//! `peers.json`: the seed peers and the peer sources: an object of only `list` (required: objects
//! of only `ip`, one IPv4 or IPv6 address without a prefix length, `port`, a port number or
//! its text, and `nodeId`, optional: the 64 lowercase hexadecimal digits of the peer's node id,
//! which a node that has one dials pinned to, `wire.md`) and `sources` (URIs). The URI rule is the
//! reference's in its form (a scheme, then only the characters a URI may hold, with `%` escapes);
//! a path such as `/peers.json` is no URI, so a local file cannot be a source, as in the
//! reference. The relay then refuses a source over HTTPS, which the reference fetches, with the
//! peer-to-peer client's check, since the client has no TLS.

use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

use serde_json::Value;
use thiserror::Error;

use crate::config::app::{integer, only};
use crate::config::embedded::embedded;

/// One seed peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerData {
    /// The address, as the file gives it.
    pub ip: String,
    /// The P2P port.
    pub port: u16,
    /// The peer's node id (32 bytes), when the file gives one: the dial is pinned to it.
    pub node_id: Option<[u8; 32]>,
}

/// `peers.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeersFile {
    /// The seed peers, in file order.
    pub list: Vec<PeerData>,
    /// The peer sources, in file order.
    pub sources: Vec<String>,
}

/// `peers.json` could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PeersError {
    /// The file could not be read.
    #[error("cannot read {}: {detail}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        detail: String,
    },
    /// The file is not JSON, or its schema refuses it.
    #[error("peers.json is not valid: {detail}")]
    Schema {
        /// What is wrong.
        detail: String,
    },
}

/// `<config_dir>/peers.json`.
pub fn load(config_dir: &Path) -> Result<PeersFile, PeersError> {
    let path = config_dir.join("peers.json");
    let text = std::fs::read_to_string(&path).map_err(|error| PeersError::Read {
        path,
        detail: error.to_string(),
    })?;
    parse(&text)
}

/// The peers of the network `network` that `config_dir` configures: its `peers.json`, as for any
/// network, and when the release carries seeds for the network, those first, then the directory's
/// entries that do not repeat a seed's address and port or an earlier source. Such a network needs no
/// `peers.json` in the directory.
pub fn load_for(network: &str, config_dir: &Path) -> Result<PeersFile, PeersError> {
    let built_in = embedded(network).and_then(|network| network.peers);
    load_with(built_in, config_dir)
}

/// [`load_for`] given the release's seeds `built_in`.
fn load_with(built_in: Option<&str>, config_dir: &Path) -> Result<PeersFile, PeersError> {
    let Some(text) = built_in else {
        return load(config_dir);
    };
    let mut file = parse(text)?;
    let path = config_dir.join("peers.json");
    let held = match std::fs::read_to_string(&path) {
        Ok(text) => parse(&text)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => PeersFile::default(),
        Err(error) => {
            return Err(PeersError::Read {
                path,
                detail: error.to_string(),
            });
        }
    };
    for peer in held.list {
        if !file
            .list
            .iter()
            .any(|s| (&s.ip, s.port) == (&peer.ip, peer.port))
        {
            file.list.push(peer);
        }
    }
    for source in held.sources {
        if !file.sources.contains(&source) {
            file.sources.push(source);
        }
    }
    Ok(file)
}

/// The `peers.json` text `text`.
pub fn parse(text: &str) -> Result<PeersFile, PeersError> {
    let schema = |detail: String| PeersError::Schema { detail };
    let json = heartwood_crypto::utils::json::parse(text).map_err(schema)?;
    let peer = |entry: &Value| {
        let entry = only(entry, &["ip", "port", "nodeId"])?;
        let ip = entry.get("ip")?.as_str().filter(|ip| is_ip(ip))?.to_owned();
        let port = u16::try_from(integer(entry.get("port")?, 0, 65_535)?).ok()?;
        let node_id = match entry.get("nodeId") {
            None => None,
            Some(id) => Some(node_id(id.as_str()?)?),
        };
        Some(PeerData { ip, port, node_id })
    };
    let uri = |source: &Value| source.as_str().filter(|uri| is_uri(uri)).map(str::to_owned);
    let file = only(&json, &["list", "sources"]).and_then(|file| {
        let list = file.get("list")?.as_array()?;
        let list: Option<Vec<_>> = list.iter().map(peer).collect();
        let sources = match file.get("sources") {
            Some(sources) => sources.as_array()?.iter().map(uri).collect(),
            None => Some(Vec::new()),
        };
        Some((list?, sources?))
    });
    let (list, sources) =
        file.ok_or_else(|| schema("it needs an object with a \"list\" of peers, each an object with an \"ip\", a \"port\" and, when given, a \"nodeId\" of 64 lowercase hexadecimal digits, and, when given, \"sources\", a list of URIs".into()))?;
    Ok(PeersFile { list, sources })
}

/// The node id in `text`: 64 lowercase hexadecimal digits.
fn node_id(text: &str) -> Option<[u8; 32]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut id = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, [high, low]) in id.iter_mut().zip(pairs) {
        *slot = digit(*high)? << 4 | digit(*low)?;
    }
    Some(id)
}

/// Whether `text` is one IPv4 address (octets of at most three digits) or one IPv6 address.
/// Prefix lengths are refused: seed peers are dialled as single addresses, not networks.
fn is_ip(text: &str) -> bool {
    if text.contains('/') {
        return false;
    }
    let number = |part: &str| {
        let digits = part.bytes().all(|b| b.is_ascii_digit());
        digits && part.len() <= 3 && part.parse::<u16>().is_ok_and(|n| n <= 255)
    };
    let octets: Vec<&str> = text.split('.').collect();
    (octets.len() == 4 && octets.iter().all(|octet| number(octet)))
        || (text.contains(':') && text.parse::<Ipv6Addr>().is_ok())
}

/// Whether `text` is a URI: a scheme, `:`, then only the characters a URI may hold, each `%`
/// followed by two hexadecimal digits.
fn is_uri(text: &str) -> bool {
    let (scheme, rest) = text.split_once(':').unwrap_or_default();
    let rest = rest.as_bytes();
    let hex = |at: usize| {
        rest.get(at + 1..at + 3)
            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    };
    let valid = |(at, b): (usize, &u8)| {
        b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?#[]".contains(b) || *b == b'%' && hex(at)
    };
    let scheme_valid = |b: u8| b.is_ascii_alphanumeric() || b"+-.".contains(&b);
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(scheme_valid)
        && rest.iter().enumerate().all(valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers(text: &str) -> Result<PeersFile, PeersError> {
        parse(text)
    }

    #[test]
    fn the_reference_schema_takes_addresses_ports_and_uris() {
        let file = peers(
            r#"{"list":[{"ip":"192.0.2.1","port":"4002"},{"ip":"2001:db8::1","port":1e3},
               {"ip":"010.1.1.1","port":" 7 "}],
               "sources":["http://192.0.2.9/peers","file:///x","https://192.0.2.9/p","x:%41"]}"#,
        )
        .unwrap();
        let ports: Vec<u16> = file.list.iter().map(|peer| peer.port).collect();
        assert_eq!(ports, [4002, 1000, 7]);
        assert_eq!(file.list[1].ip, "2001:db8::1");
        assert_eq!(file.sources.len(), 4);
        assert_eq!(peers(r#"{"list":[]}"#).unwrap(), PeersFile::default());
    }

    #[test]
    fn a_node_id_is_optional_and_is_64_lowercase_hexadecimal_digits() {
        let id = "ab".repeat(32);
        let text = format!(
            r#"{{"list":[{{"ip":"192.0.2.1","port":7668,"nodeId":"{id}"}},{{"ip":"192.0.2.2","port":7668}}]}}"#
        );
        let file = peers(&text).unwrap();
        assert_eq!(file.list[0].node_id, Some([0xab; 32]));
        assert_eq!(file.list[1].node_id, None);
        for bad in [
            id.to_uppercase(),
            "ab".repeat(31),
            format!("{id}0"),
            "zz".repeat(32),
        ] {
            let text = format!(r#"{{"list":[{{"ip":"192.0.2.1","port":1,"nodeId":"{bad}"}}]}}"#);
            assert!(
                matches!(peers(&text), Err(PeersError::Schema { .. })),
                "{bad}"
            );
        }
        let numeric = r#"{"list":[{"ip":"192.0.2.1","port":1,"nodeId":7}]}"#;
        assert!(matches!(peers(numeric), Err(PeersError::Schema { .. })));
    }

    #[test]
    fn a_seed_ip_is_one_address_without_a_prefix_length() {
        for ip in ["192.0.2.1/32", "198.51.100.0/24", "2001:db8::1/64"] {
            let text = format!(
                r#"{{"list":[{{"ip":"{ip}","port":27668,"nodeId":"{}"}}]}}"#,
                "ab".repeat(32)
            );
            assert!(
                matches!(peers(&text), Err(PeersError::Schema { .. })),
                "{ip}"
            );
        }
        assert!(peers(r#"{"list":[{"ip":"192.0.2.1","port":27668}]}"#).is_ok());
        assert!(peers(r#"{"list":[{"ip":"2001:db8::1","port":27668}]}"#).is_ok());
    }

    #[test]
    fn the_reference_schema_refuses_the_rest() {
        for text in [
            "",
            "[]",
            r#"{"sources":[]}"#,
            r#"{"list":[],"extra":1}"#,
            r#"{"list":null}"#,
            r#"{"list":[{"ip":"192.0.2.1"}]}"#,
            r#"{"list":[{"ip":"192.0.2.1","port":4002,"x":1}]}"#,
            r#"{"list":[{"ip":"192.0.2.1","port":65536}]}"#,
            r#"{"list":[{"ip":"192.0.2.1","port":"4002.5"}]}"#,
            r#"{"list":[{"ip":"192.0.2.1","port":"-0e0"}]}"#,
            r#"{"list":[{"ip":"192.0.2.256","port":1}]}"#,
            r#"{"list":[{"ip":"0192.0.2.1","port":1}]}"#,
            r#"{"list":[{"ip":"192.0.2.1/33","port":1}]}"#,
            r#"{"list":[{"ip":"192.0.2.1/08","port":1}]}"#,
            r#"{"list":[{"ip":"fe80::1%eth0","port":1}]}"#,
            r#"{"list":[{"ip":"2001:db8::1/129","port":1}]}"#,
            r#"{"list":[{"ip":"localhost","port":1}]}"#,
            r#"{"list":[],"sources":"http://192.0.2.9/"}"#,
            r#"{"list":[],"sources":["/peers.json"]}"#,
            r#"{"list":[],"sources":["http://192.0.2.9/a b"]}"#,
            r#"{"list":[],"sources":["http://192.0.2.9/%zz"]}"#,
            r#"{"list":[],"sources":[""]}"#,
        ] {
            assert!(
                matches!(peers(text), Err(PeersError::Schema { .. })),
                "{text}"
            );
        }
    }

    #[test]
    fn a_refused_file_is_told_its_whole_shape() {
        // The outer shape and an entry are refused by one message, so it names both.
        for text in [
            r#"[{"ip":"192.0.2.1","port":4002}]"#,
            r#"{"peers":[]}"#,
            r#"{"list":[{"ip":"192.0.2.1"}]}"#,
        ] {
            let error = peers(text).unwrap_err().to_string();
            for part in ["an object", "\"list\"", "\"nodeId\"", "\"sources\""] {
                assert!(error.contains(part), "{part} of {text}: {error}");
            }
        }
    }

    #[test]
    fn a_name_given_twice_is_refused_with_the_name() {
        let entry = r#"{"ip":"192.0.2.1","port":1}"#;
        for (text, name) in [
            (format!(r#"{{"list":[{entry}],"list":[]}}"#), "list"),
            (
                r#"{"list":[{"ip":"192.0.2.1","port":1,"port":2}]}"#.into(),
                "port",
            ),
        ] {
            let error = peers(&text).expect_err(name).to_string();
            let said = format!("the name {name:?} is given twice in one object");
            assert_eq!(error, format!("peers.json is not valid: {said}"));
        }
        assert_eq!(
            peers(&format!(r#"{{"list":[{entry},{entry}]}}"#))
                .unwrap()
                .list
                .len(),
            2
        );
    }

    #[test]
    fn a_missing_file_is_named() {
        let error = load(Path::new("/nonexistent-heartwood-config")).unwrap_err();
        assert!(error.to_string().contains("peers.json"), "{error}");
    }

    /// The seeds a test release carries for a network, as `networks/testnet/peers.json` would.
    const BUILT_IN: &str = include_str!("testdata/testnet/peers.json");

    /// A configuration directory of its own, holding `peers` as `peers.json` when given.
    fn directory(name: &str, peers: Option<&str>) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "heartwood-kernel-peers-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(text) = peers {
            std::fs::write(dir.join("peers.json"), text).unwrap();
        }
        dir
    }

    #[test]
    fn a_network_that_carries_seeds_lists_them_and_needs_no_file() {
        let dir = directory("only-built-in", None);
        let file = load_with(Some(BUILT_IN), &dir).expect("the release's seeds");
        assert_eq!(file, parse(BUILT_IN).unwrap());
        assert_eq!(file.list.len(), 2);
        assert_eq!(file.list[0].node_id, Some([0xab; 32]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_directorys_peers_come_after_the_seeds_and_do_not_repeat_them() {
        let own = r#"{"list":[{"ip":"203.0.113.11","port":27668,"nodeId":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"},{"ip":"203.0.113.50","port":27668}],"sources":["http://203.0.113.9/peers"]}"#;
        let dir = directory("merged", Some(own));
        let file = load_with(Some(BUILT_IN), &dir).unwrap();
        let ips: Vec<_> = file.list.iter().map(|p| p.ip.as_str()).collect();
        assert_eq!(ips, ["203.0.113.10", "203.0.113.11", "203.0.113.50"]);
        // The seed's entry for an address stands; the directory's repeat of it is dropped.
        assert_eq!(file.list[1].node_id, None);
        assert_eq!(file.sources, ["http://203.0.113.9/peers"]);
        // A file that cannot be read stays an error even beside seeds.
        let bad = directory("bad", Some("{"));
        assert!(matches!(
            load_with(Some(BUILT_IN), &bad),
            Err(PeersError::Schema { .. })
        ));
        for d in [dir, bad] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn a_network_that_carries_no_seeds_reads_its_file_as_before() {
        let missing = Path::new("/nonexistent-heartwood-config");
        for network in ["devnet", "devnet-lab", "mainnet"] {
            let error = load_for(network, missing).unwrap_err();
            assert!(
                matches!(error, PeersError::Read { .. }),
                "{network}: {error}"
            );
        }
        assert!(matches!(
            load_with(None, missing),
            Err(PeersError::Read { .. })
        ));
        let own = r#"{"list":[{"ip":"203.0.113.50","port":27668}]}"#;
        let dir = directory("own", Some(own));
        assert_eq!(load_for("devnet", &dir), load(&dir));
        assert_eq!(load_with(None, &dir), parse(own));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_embedded_test_profiles_seeds_are_its_peers() {
        let dir = directory("profile", None);
        let file = load_for("embedded-test", &dir).expect("the profile's seeds");
        assert_eq!(file.list.len(), 1);
        assert_eq!(file.list[0].ip, "203.0.113.20");
        let _ = std::fs::remove_dir_all(dir);
    }
}
