//! A node's tree: the directories, `.env`, `app.json`, `config.json`, `peers.json`, the crypto
//! files, the node key and, for a node that forges, `validators.json`.

use std::fs;
use std::net::SocketAddr;

use heartwood_crypto::genesis::devnet::NodeOption;
use heartwood_crypto::utils::js;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::config::{make_private_dir, write_key_file};
use crate::config_forger::{self, ValidatorFlags, Wiped, consensus_entry};
use crate::devnet::chain::{ChainValidator, MANIFEST, NodeKey};
use crate::devnet::manifest::{io, pretty, write};
use crate::devnet::{API_PORT, InitOptions, ManifestNode, NETWORK, P2P_PORT, Result};
use crate::errors::DevnetError;
use crate::node_key;

/// The relay profile's components, in the node's start order, before and after `p2p`.
const RELAY_BEFORE_P2P: [&str; 5] = ["logger", "state", "database", "transactions", "pool"];
const RELAY_AFTER_P2P: [&str; 2] = ["blockchain", "api"];

/// The most relays a forger names (the forger's own limit).
pub(crate) const MAX_RELAYS: usize = 3;

/// The package name of the component `name`.
pub(crate) fn package(name: &str) -> String {
    format!("heartwood-{name}")
}

/// What `.env` carries beyond the node's addresses.
pub(crate) struct Settings<'a> {
    pub(crate) log_level: &'a str,
    pub(crate) min_network_reach: u32,
    /// The options of the nodes' components, for every node or for one.
    pub(crate) node_options: &'a [NodeOption],
}

impl<'a> Settings<'a> {
    pub(crate) fn of(options: &'a InitOptions) -> Settings<'a> {
        Settings {
            log_level: &options.log_level,
            min_network_reach: options.min_network_reach,
            node_options: &options.node_options,
        }
    }
}

/// The text of a node's `.env`.
fn env_text(address: &str, settings: &Settings<'_>) -> String {
    let (level, reach) = (settings.log_level, settings.min_network_reach);
    format!(
        "# A devnet node, written by `heartwood devnet init`. Keep comments on their own lines.\n\
         HEARTWOOD_LOG_LEVEL={level}\nHEARTWOOD_LOG_LEVEL_FILE={level}\n\n\
         HEARTWOOD_P2P_HOST={address}\nHEARTWOOD_P2P_PORT={P2P_PORT}\n\
         HEARTWOOD_P2P_MIN_NETWORK_REACH={reach}\n"
    )
}

/// The profiles of `app.json` for `node`: the relay's components, the forger's, and for a core
/// node the two together. `relays` names, for the forger, the relays it uses with their node ids.
fn app_json(
    node: &ManifestNode,
    relays: &[(SocketAddr, &str)],
    access: &[String],
    settings: &Settings<'_>,
) -> Value {
    let plugin = |name: &str| json!({ "package": package(name) });
    let with = |name: &str, options: Value| json!({ "package": package(name), "options": options });
    let address = node.address.to_string();
    let devnet = json!({ "addressing": "alias", "address": address });
    let mut p2p_options = json!({ "remoteAccess": access, "devnet": devnet });
    // The options asked for, for every node and for this one: the node's configuration judges them
    // as it judges any option of the entry.
    let mine = |option: &&NodeOption| option.node.is_none_or(|n| n == node.index);
    for option in settings.node_options.iter().filter(mine) {
        if let Some(path) = option.key.strip_prefix("p2p.") {
            insert_path(&mut p2p_options, path, option.value.clone());
        }
    }
    let p2p = with("p2p", p2p_options);
    let names = |names: &[&str]| names.iter().map(|name| plugin(name)).collect::<Vec<_>>();
    // The API reads its address from its entry here, not from the environment: on a devnet each
    // node listens on its own address.
    let api_options = json!({ "server": { "http": { "host": address, "port": API_PORT } } });
    let after = RELAY_AFTER_P2P.map(|name| match name {
        "api" => with(name, api_options.clone()),
        _ => plugin(name),
    });
    let relay = [names(&RELAY_BEFORE_P2P), vec![p2p], after.to_vec()].concat();
    let entry = |(host, node_id): &(SocketAddr, &str)| json!({ "address": host.ip().to_string(), "port": host.port(), "nodeId": node_id });
    let hosts: Vec<Value> = relays.iter().map(entry).collect();
    let local = node.forger_address.unwrap_or(node.address).to_string();
    let forger = with("forger", json!({ "relays": hosts, "localAddress": local }));
    // The schema requires the three profiles, the `core` one too: the relay's components and
    // the forger's, for the one process of a core node.
    let core = match node.core {
        true => [relay.clone(), vec![forger.clone()]].concat(),
        false => Vec::new(),
    };
    json!({ "core": { "plugins": core }, "relay": { "plugins": relay }, "forger": {
        "plugins": [plugin("logger"), plugin("transactions"), forger] } })
}

/// Set `value` at the dotted `path` of the object `options`, making the objects on the way.
fn insert_path(options: &mut Value, path: &str, value: Value) {
    let (head, rest) = path
        .split_once('.')
        .map_or((path, None), |(h, r)| (h, Some(r)));
    let Some(map) = options.as_object_mut() else {
        return;
    };
    match rest {
        None => drop(map.insert(head.to_owned(), value)),
        Some(rest) => insert_path(map.entry(head).or_insert_with(|| json!({})), rest, value),
    }
}

/// Write node `node`'s tree. `nodes` are all the nodes with their node ids set, `crypto` the
/// chain's four files, `manifest` the generator's record of the build, `hosted` the validators the node's forger holds, and `key` the node's key.
pub(crate) fn write_node(
    node: &ManifestNode,
    nodes: &[ManifestNode],
    settings: &Settings<'_>,
    crypto: &[(&str, Vec<u8>)],
    manifest: &[u8],
    hosted: &[&ChainValidator],
    key: &NodeKey,
) -> Result<()> {
    let private = |dir: &std::path::Path| {
        make_private_dir(dir).map_err(|error| DevnetError::Guard(error.to_string()))
    };
    private(&node.dir)?;
    let paths = node.paths();
    for dir in [
        &paths.data,
        &paths.cache,
        &paths.log,
        &paths.temp,
        &paths.config,
    ] {
        private(dir)?;
    }
    let crypto_dir = paths.config.join("crypto");
    fs::create_dir_all(&crypto_dir).map_err(io(&crypto_dir))?;
    for (name, bytes) in crypto {
        write(&crypto_dir.join(name), bytes)?;
    }
    // The generator's record of the build, beside `crypto`: a node refuses to start on a
    // milestones file that it does not record.
    write(&paths.config.join(MANIFEST), manifest)?;
    let config = &paths.config;
    let address = node.address.to_string();
    write(
        &config.join(".env"),
        env_text(&address, settings).as_bytes(),
    )?;
    // The forger's relays, each with the node id of the key it must present.
    let id_of = |host: &SocketAddr| {
        let found = nodes.iter().find(|other| other.p2p() == *host);
        found.map(|other| (*host, other.node_id.as_str()))
    };
    let relays: Vec<(SocketAddr, &str)> = node.forger_hosts.iter().filter_map(id_of).collect();
    if relays.len() != node.forger_hosts.len() {
        return Err(DevnetError::Counts(format!(
            "node {}'s forger names a relay that is not a node of the devnet",
            node.index
        )));
    }
    // The addresses a relay admits as its forgers': its own, and the source address of each
    // forger that uses it.
    let own = node.p2p();
    let mut access = vec![address.clone()];
    for other in nodes.iter().filter(|n| n.forger_hosts.contains(&own)) {
        let forger = other.forger_address.map(|forger| forger.to_string());
        access.extend(forger.filter(|forger| !access.contains(forger)));
    }
    let save = |name: &str, value: Value| write(&config.join(name), pretty(&value).as_bytes());
    save("app.json", app_json(node, &relays, &access, settings))?;
    save(
        "config.json",
        json!({ "token": format!("node{}", node.index), "network": NETWORK }),
    )?;
    let others = nodes
        .iter()
        .filter(|n| n.index != node.index || nodes.len() == 1);
    let peer = |n: &ManifestNode| json!({ "ip": n.address.to_string(), "port": P2P_PORT, "nodeId": n.node_id });
    save(
        "peers.json",
        json!({ "list": others.map(peer).collect::<Vec<_>>() }),
    )?;
    write_node_key(node, key)?;
    if hosted.is_empty() {
        return Ok(());
    }
    let flags: Vec<ValidatorFlags> = hosted
        .iter()
        .map(|validator| ValidatorFlags {
            address: Some(validator.address.clone()),
            consensus_seed: Some(validator.consensus_seed.as_str().to_owned()),
            consensus_keystore: None,
        })
        .collect();
    config_forger::write(config, &flags, false)
        .map_err(|error| DevnetError::Guard(format!("node {}: {error}", node.index)))
}

/// The relay's node key file, in the form `config node-key` writes (mode 0600).
fn write_node_key(node: &ManifestNode, key: &NodeKey) -> Result<()> {
    let mut entry = match consensus_entry(&*seed_bytes(key)?, &key.key_id) {
        Value::Object(fields) => fields,
        _ => Map::new(),
    };
    entry.insert("format".to_owned(), node_key::FORMAT.into());
    let document = Wiped::new(Value::Object(entry));
    let text = Zeroizing::new(js::stringify(&document, 4) + "\n");
    let path = node.paths().config.join(node_key::FILE_NAME);
    write_key_file(&path, text.as_bytes(), true)
        .map_err(|error| DevnetError::Guard(format!("node {}: {error}", node.index)))
}

fn seed_bytes(key: &NodeKey) -> Result<Zeroizing<[u8; 32]>> {
    heartwood_primitives::hex::decode_array::<32>(&key.seed)
        .map(Zeroizing::new)
        .map_err(|_| DevnetError::Guard("a node key seed is not 32 bytes".to_owned()))
}

#[cfg(test)]
mod tests {
    use heartwood_kernel::config::names::COMPONENTS;

    use super::*;

    #[test]
    fn every_component_is_one_the_node_knows() {
        let known: Vec<&str> = COMPONENTS.iter().map(|(_, package)| *package).collect();
        let used = RELAY_BEFORE_P2P
            .iter()
            .chain(&RELAY_AFTER_P2P)
            .chain(&["p2p", "forger"]);
        for name in used {
            assert!(known.contains(&package(name).as_str()), "{name}");
        }
    }

    #[test]
    fn the_environment_names_the_nodes_addresses_and_the_ports_of_a_devnet() {
        let settings = Settings {
            log_level: "debug",
            min_network_reach: 2,
            node_options: &[],
        };
        let text = env_text("127.0.0.12", &settings);
        for line in [
            "HEARTWOOD_LOG_LEVEL=debug",
            "HEARTWOOD_LOG_LEVEL_FILE=debug",
            "HEARTWOOD_P2P_HOST=127.0.0.12",
            "HEARTWOOD_P2P_PORT=27668",
            "HEARTWOOD_P2P_MIN_NETWORK_REACH=2",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}");
        }
        assert!(!text.contains("CORE_"));
        assert!(
            !text.contains("HEARTWOOD_API_"),
            "the API reads no variable"
        );
        let names = heartwood_kernel::config::names::check_names(
            text.lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split('=').next()),
        );
        assert!(names.is_ok(), "{names:?}");
    }
}
