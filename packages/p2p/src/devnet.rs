//! A devnet node's addressing: in mode B every node of a local devnet takes its own loopback
//! address, so the reference's rules per address (one socket per address, bans, the forger's
//! addresses) hold between nodes on one host.
//!
//! With [`Addressing::Alias`], peer candidates are loopback addresses in 127.0.0.0/8 (the node's
//! own address and every `remoteAccess` address refused: a forger's address is never a peer),
//! outbound sockets and the port probes bind to the node's address, and the runtime guards hold
//! the node to a devnet. [`Addressing::Off`] is every other node.
//!
//! A devnet build (feature `devnet`) also reads a deny file (`denyFile`, `read_deny`): the test
//! seam that partitions a devnet. No release build has it.

#[cfg(feature = "node")]
use std::net::IpAddr;

#[cfg(feature = "node")]
use thiserror::Error;

/// Whether a network's name is a devnet's. The one copy lives in the kernel (reachable without this
/// crate's `node` feature, so the forger can call it through this path); it is re-exported here as
/// `heartwood_p2p::devnet::is_devnet_network`, the name the devnet guard and the forger's plan guard
/// both use.
pub use heartwood_kernel::is_devnet_network;

/// How a node takes its address.
#[cfg(feature = "node")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Addressing {
    /// The reference's rules: no devnet addressing.
    #[default]
    Off,
    /// Mode B: the node's own loopback address.
    Alias {
        /// The node's address.
        address: IpAddr,
    },
}

#[cfg(feature = "node")]
impl Addressing {
    /// The address outbound sockets bind to, in mode B.
    pub fn bind_address(&self) -> Option<IpAddr> {
        match self {
            Addressing::Off => None,
            Addressing::Alias { address } => Some(*address),
        }
    }
}

/// A devnet guard refused the node's start.
#[cfg(feature = "node")]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("devnet addressing: {0}")]
pub struct GuardError(pub String);

/// The `devnet` block of the p2p options: `{"addressing": "alias", "address": <IP>}`, or
/// `{"addressing": "off"}`.
#[cfg(feature = "devnet")]
pub fn from_options(value: &serde_json::Value) -> Result<Addressing, crate::errors::OptionsError> {
    let invalid = |key: &str, reason: &str| crate::errors::OptionsError {
        key: format!("devnet.{key}"),
        reason: reason.to_owned(),
    };
    let address = value.get("address").map(|address| {
        let text = address.as_str().unwrap_or_default();
        text.parse::<IpAddr>()
            .map_err(|_| invalid("address", "must be an IP address"))
    });
    match value.get("addressing").and_then(serde_json::Value::as_str) {
        Some("off") => Ok(Addressing::Off),
        Some("alias") => match address {
            Some(address) => Ok(Addressing::Alias { address: address? }),
            None => Err(invalid("address", "is required with alias addressing")),
        },
        _ => Err(invalid("addressing", "must be alias or off")),
    }
}

/// The deny file of the `devnet` block (`denyFile`), a test seam of devnet builds: an absolute
/// path, or none.
#[cfg(feature = "devnet")]
pub fn deny_file_of(
    value: &serde_json::Value,
) -> Result<Option<std::path::PathBuf>, crate::errors::OptionsError> {
    let Some(path) = value.get("denyFile") else {
        return Ok(None);
    };
    match path.as_str().map(std::path::Path::new) {
        Some(path) if path.is_absolute() => Ok(Some(path.to_path_buf())),
        _ => Err(crate::errors::OptionsError {
            key: "devnet.denyFile".to_owned(),
            reason: "must be an absolute path".to_owned(),
        }),
    }
}

/// The addresses the deny file at `path` lists: each line that is a loopback address in
/// 127.0.0.0/8. A missing, unreadable or empty file lists none; any other line is ignored. A
/// listed address is not taken as a new peer, its connections are refused at accept and its open
/// inbound sessions close (a forger's address excepted). A session this node opened to a listed
/// peer closes when that peer's file lists this node: a cut holds when both sides list each other,
/// as the devnet partition tool writes the files.
#[cfg(feature = "devnet")]
pub fn read_deny(path: &std::path::Path) -> std::collections::BTreeSet<IpAddr> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let listed = text
        .lines()
        .filter_map(|line| line.trim().parse::<IpAddr>().ok());
    let listed = listed.map(|ip| ip.to_canonical());
    listed.filter(|ip| is_loopback_v4(*ip)).collect()
}

/// Whether the deny file `file`, if there is one, lists `ip`.
#[cfg(feature = "devnet")]
pub fn is_denied(file: Option<&std::path::Path>, ip: IpAddr) -> bool {
    file.is_some_and(|path| read_deny(path).contains(&ip.to_canonical()))
}

/// The deny file read again and again, with a log line for each address it starts or stops
/// listing.
#[cfg(feature = "devnet")]
#[derive(Debug)]
pub struct DenyWatch {
    path: std::path::PathBuf,
    denied: std::collections::BTreeSet<IpAddr>,
}

#[cfg(feature = "devnet")]
impl DenyWatch {
    /// A watch of the file at `path` that has read nothing yet.
    pub fn new(path: std::path::PathBuf) -> DenyWatch {
        let denied = std::collections::BTreeSet::new();
        DenyWatch { path, denied }
    }

    /// Read the file again: the addresses it lists now.
    pub fn refresh(&mut self) -> &std::collections::BTreeSet<IpAddr> {
        let now = read_deny(&self.path);
        for address in now.difference(&self.denied) {
            heartwood_kernel::info!("Devnet partition: {address} denied");
        }
        for address in self.denied.difference(&now) {
            heartwood_kernel::info!("Devnet partition: {address} allowed again");
        }
        self.denied = now;
        &self.denied
    }
}

/// The runtime guards of mode B at a node's start, with the node's `options` on the network named
/// `network_name`: the network is a devnet (named `devnet` or `devnet-...`), the node's address is
/// a loopback address in 127.0.0.0/8, the server listens on that address (`server.hostname`),
/// and `remoteAccess` is not empty and holds only loopback addresses. Without devnet addressing
/// there is nothing to guard. A node that passes logs a warning naming the mode.
#[cfg(feature = "node")]
pub fn guard(options: &crate::options::P2pOptions, network_name: &str) -> Result<(), GuardError> {
    // The deny file and the freeze need devnet addressing on a devnet.
    #[cfg(feature = "devnet")]
    if options.addressing == Addressing::Off || !is_devnet_network(network_name) {
        let set = [
            (options.deny_file.is_some(), "denyFile"),
            (options.frozen, "frozen"),
        ];
        if let Some((_, key)) = set.iter().find(|(on, _)| *on) {
            let reason = format!("devnet.{key} needs alias addressing on a devnet");
            return Err(GuardError(reason));
        }
    }
    let Addressing::Alias { address } = options.addressing else {
        return Ok(());
    };
    let refuse = |reason: String| Err(GuardError(reason));
    let devnet = is_devnet_network(network_name);
    if !devnet {
        return refuse(format!("the network {network_name} is not a devnet"));
    }
    if !is_loopback_v4(address) {
        return refuse(format!(
            "the node's address {address} is not in 127.0.0.0/8"
        ));
    }
    if options.host != address {
        let host = options.host;
        return refuse(format!(
            "the server listens on {host}, not on the node's address {address}"
        ));
    }
    let loopback = |entry: &String| {
        entry
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
    };
    if options.remote_access.is_empty() || !options.remote_access.iter().all(loopback) {
        return refuse(
            "remoteAccess must list loopback addresses only, and at least one".to_owned(),
        );
    }
    heartwood_kernel::warning!(
        "Devnet addressing: this node is {address} and accepts peers in 127.0.0.0/8 only"
    );
    #[cfg(feature = "devnet")]
    if options.frozen {
        heartwood_kernel::warning!(
            "Devnet freeze: this relay takes no block, tip or transaction from any peer"
        );
    }
    Ok(())
}

/// The runtime guard of a listener other than the peer server (`what`, on `host`) in mode B: it
/// must listen on a loopback address in 127.0.0.0/8, never on a wildcard or a routable address.
/// Without devnet addressing there is nothing to guard.
#[cfg(feature = "node")]
pub fn guard_listener(addressing: &Addressing, what: &str, host: IpAddr) -> Result<(), GuardError> {
    match addressing {
        Addressing::Alias { .. } if !is_loopback_v4(host) => Err(GuardError(format!(
            "{what} listens on {host}, which is not in 127.0.0.0/8"
        ))),
        _ => Ok(()),
    }
}

#[cfg(feature = "node")]
fn is_loopback_v4(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V4(v4) if v4.is_loopback())
}

/// Whether `candidate` may become a peer in mode B: a loopback address in 127.0.0.0/8 other than
/// the node's own and the `remoteAccess` addresses. Every candidate may without devnet
/// addressing.
#[cfg(feature = "node")]
pub fn is_candidate(addressing: &Addressing, candidate: IpAddr, remote_access: &[IpAddr]) -> bool {
    let candidate = candidate.to_canonical();
    match addressing {
        Addressing::Off => true,
        Addressing::Alias { address } => {
            is_loopback_v4(candidate)
                && candidate != *address
                && !remote_access.contains(&candidate)
        }
    }
}

#[cfg(test)]
#[cfg(feature = "devnet")]
mod tests {
    use super::*;
    use serde_json::json;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("heartwood-deny-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("partition.deny")
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_deny_file_lists_one_loopback_address_per_line() {
        let path = scratch("lines");
        let text = "127.0.0.12\n  127.0.0.13  \n::ffff:127.0.0.14\n\n10.0.0.15\n192.0.2.16\n";
        std::fs::write(&path, text).unwrap();
        let listed: Vec<IpAddr> = read_deny(&path).into_iter().collect();
        assert_eq!(
            listed,
            [ip("127.0.0.12"), ip("127.0.0.13"), ip("127.0.0.14")]
        );
        assert!(is_denied(Some(&path), ip("::ffff:127.0.0.13")));
        assert!(!is_denied(Some(&path), ip("10.0.0.15")));
        assert!(!is_denied(None, ip("127.0.0.12")));
        let mut watch = DenyWatch::new(path.clone());
        assert_eq!(watch.refresh().len(), 3);
        std::fs::write(&path, "127.0.0.13\n").unwrap();
        assert_eq!(
            watch.refresh().iter().copied().collect::<Vec<_>>(),
            [ip("127.0.0.13")]
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_missing_or_empty_deny_file_denies_nothing() {
        let path = scratch("empty");
        let _ = std::fs::remove_file(&path);
        assert!(read_deny(&path).is_empty());
        assert!(!is_denied(Some(&path), ip("127.0.0.12")));
        std::fs::write(&path, "").unwrap();
        assert!(read_deny(&path).is_empty());
        let mut watch = DenyWatch::new(path.clone());
        assert!(watch.refresh().is_empty());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn the_deny_file_must_be_an_absolute_path() {
        let absolute = json!({"denyFile": "/run/devnet/node1/partition.deny"});
        let path = deny_file_of(&absolute).unwrap();
        assert_eq!(path, Some("/run/devnet/node1/partition.deny".into()));
        assert_eq!(deny_file_of(&json!({"addressing": "off"})), Ok(None));
        for refused in [json!("node1/partition.deny"), json!(""), json!(5)] {
            let error = deny_file_of(&json!({ "denyFile": refused })).unwrap_err();
            assert_eq!(error.key, "devnet.denyFile");
        }
    }
}
