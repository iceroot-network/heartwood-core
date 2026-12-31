//! The open files of a role: the relay, the core role, the indexer and the forger raise their soft
//! limit of open files to the hard limit at their start, before they open a store or a socket
//! ([`heartwood_cli::open_files::raise`]). A relay or an indexer whose limit stays below what its
//! connection limits need says so in its log once the logger runs, with the numbers; the doctor
//! reads the same figure ([`needed`]).

use heartwood_cli::Role;
use heartwood_cli::open_files::{self, OpenFiles};

use crate::config::{Package, RelayConfig};
use crate::options;

/// The open files the servers of `role` started from `config` need: the peer-to-peer server's
/// inbound connections, the API's (a relay and the core role) or the indexer's server's
/// connections, and the files a node holds besides them. `None` when an option is refused: the
/// start refuses it in its own words.
pub fn needed(config: &RelayConfig, role: Role) -> Option<u64> {
    let p2p = options::p2p(&config.entry(Package::P2p), &config.env).ok()?;
    let ports = config.crypto.network.ports.as_ref();
    let served = match role {
        Role::Indexer => {
            let port = ports.map(|ports| ports.indexer);
            let server = options::indexer(&config.entry(Package::Indexer), port).ok()?;
            server.map_or(0, |server| server.max_connections)
        }
        _ if config.components.contains(&Package::Api) => {
            let port = ports.map(|ports| ports.api);
            let api = options::api(&config.entry(Package::Api), port).ok()?;
            api.filter(|api| api.enabled)
                .map_or(0, |api| api.limits.max_connections)
        }
        _ => 0,
    };
    let connections = p2p.max_inbound_connections.saturating_add(served);
    Some(open_files::needed(
        u64::try_from(connections).unwrap_or(u64::MAX),
    ))
}

/// Say in the log when the limit of open files `files` (what [`open_files::raise`] left) is below
/// `need`. Nothing is said when either could not be read.
pub fn warn_if_short(files: Option<OpenFiles>, need: Option<u64>) {
    let (Some(files), Some(need)) = (files, need) else {
        return;
    };
    if files.soft < need {
        let (soft, hard) = (files.soft, files.hard);
        heartwood_kernel::warning!(
            "The limit of open files is {soft} (hard limit {hard}), below the {need} that this node's connection limits need: raise the hard limit (LimitNOFILE= of the service unit, or the user's limit), or the node may stop when its files run out"
        );
    }
}
