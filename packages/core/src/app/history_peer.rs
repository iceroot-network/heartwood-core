//! One outbound HIST session for a stopped, pinned development profile. The
//! caller holds the profile locks. Neither discovery nor a live chain is needed.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use heartwood_cli::Instance;
use heartwood_kernel::config::{PeersFile, Role, app, crypto::CryptoFiles, env, peers};
use heartwood_kernel::ip;
use heartwood_p2p::handshake::{HelloExchange, HelloRefusal, LocalHello, accept_hello};
use heartwood_p2p::seams::PeerRules;
use heartwood_p2p::tls::{self, NodeId, NodeIdentity, TlsProfile};
use heartwood_p2p::utils::{is_valid_version::is_valid_version, rules::Rules};
use heartwood_p2p::{Connector, P2pOptions, devnet};
use heartwood_p2p_wire::{RouteId, codecs::history, hello::Hello, limits, requests::Headers};
use tokio::time::{Instant, sleep};

use super::network::{NetworkRules, pinned_genesis};
use super::transport::operator_pins;
use crate::VERSION;

pub(crate) struct Donor {
    address: SocketAddr,
    options: Arc<P2pOptions>,
    rules: Rules,
    connector: Connector,
}

// Only the profile's pinned files participate. No process overrides or
// substitution of a seed from a release, URL, discovery or a previous run.
fn options(profile: &Instance) -> Result<P2pOptions, String> {
    let config = &profile.paths.config;
    let app = app::load(config, Role::Relay).map_err(|e| e.to_string())?;
    let package = crate::config::Package::P2p.name();
    let mut entries = app.plugins.iter().filter(|p| p.package == package);
    let entry = entries.next().ok_or("no peer configuration")?;
    if entries.next().is_some() {
        return Err("ambiguous peer configuration".into());
    }
    let env = env::load(config, config, &profile.token, []).map_err(|e| e.to_string())?;
    let options = crate::options::p2p(&entry.options, &env).map_err(|e| e.to_string())?;
    #[cfg(feature = "devnet")]
    {
        let deny = config.join("deny");
        let present = deny.try_exists().map_err(|e| e.to_string())?;
        if options.deny_file != present.then_some(deny) {
            return Err("expected the pinned deny file".into());
        }
    }
    Ok(options)
}

fn allowed(options: &P2pOptions, address: IpAddr) -> bool {
    #[cfg(feature = "devnet")]
    if options.frozen || devnet::is_denied(options.deny_file.as_deref(), address) {
        return false;
    }
    let ip = address.to_string();
    ip::is_whitelisted(&options.whitelist, &ip) && !ip::is_blacklisted(&options.blacklist, &ip)
}

fn select(
    options: &P2pOptions,
    peers: &PeersFile,
    index: usize,
) -> Result<(IpAddr, SocketAddr, NodeId), String> {
    devnet::guard(options, "devnet").map_err(|e| e.to_string())?;
    let local = options
        .addressing
        .bind_address()
        .ok_or("missing devnet alias")?;
    let selected = peers.list.get(index).ok_or("unknown history donor")?;
    let id = NodeId(selected.node_id.ok_or("missing donor nodeId")?);
    let mut text = selected.ip.clone();
    let rules = Rules::from_options(options);
    if !peers.sources.is_empty()
        || selected.port == 0
        || !rules.is_valid_peer(&mut text, false, &[local])
        || text != selected.ip
    {
        return Err("expected a listed loopback peer".into());
    }
    let ip = text.parse::<IpAddr>().map_err(|e| e.to_string())?;
    let operator = operator_pins(&options.pinned_peers)?;
    if !allowed(options, ip)
        || operator.expected(ip).is_some_and(|pin| pin != id)
        || peers.list.iter().any(|p| {
            p.node_id.is_none()
                || (p.ip.parse::<IpAddr>().is_ok_and(|a| a.to_canonical() == ip)
                    && p.node_id != selected.node_id)
        })
    {
        return Err("history donor denied or conflicting nodeId".into());
    }
    Ok((local, SocketAddr::new(ip, selected.port), id))
}

// The only local tip is the verified genesis. A donor may already have
// crossed the protocol change announced there. Check its floor at that step.
// No part of the donor's hello can move the local tip or supply an activation.
fn exchange(
    files: &CryptoFiles,
    mine: NodeId,
    expected: NodeId,
    configured: Vec<String>,
) -> Result<HelloExchange, String> {
    let milestones = files.milestones.clone();
    let next = milestones
        .entries()
        .iter()
        .filter(|entry| entry.height > 1)
        .find_map(|entry| Some((entry.height, entry.values.protocol_version?)));
    let local = LocalHello {
        hello: Hello {
            chain_id: files.network.chain_id,
            genesis_hash: files.network.genesis_hash.ok_or("no pinned genesis")?,
            protocol_version: milestones.protocol_at(1),
            next,
            node_id: mine.0,
            validator: None,
            p2p_port: 0,
            api_port: 0,
            indexer_port: 0,
            version: VERSION.to_owned(),
        },
    };
    let send = local.to_bytes().map_err(|e| e.to_string())?;
    let check = move |bytes: &[u8]| {
        let accepted = accept_hello(Some(&milestones), &local, bytes, expected)?;
        if accepted.validator.is_some() {
            return Err(HelloRefusal::ValidatorKey);
        }
        let peer = accepted.remote;
        let height = match next {
            Some((height, version)) if peer.protocol_version == version && peer.next.is_none() => {
                height
            }
            _ if peer.protocol_version == local.hello.protocol_version && peer.next == next => 1,
            _ => return Err(HelloRefusal::IncompatibleProtocol),
        };
        let floor = milestones.floor_at(height, milestones.at(height));
        for version in [VERSION, &peer.version] {
            if !is_valid_version(Some(version), floor, &configured, "devnet") {
                return Err(HelloRefusal::IncompatibleProtocol);
            }
        }
        Ok(())
    };
    Ok(HelloExchange {
        send,
        check: Arc::new(check),
        current: Arc::new(|| true), // Both local genesis and its schedule are immutable.
    })
}

impl Donor {
    pub(crate) fn new(
        profile: &Instance,
        files: &CryptoFiles,
        genesis: &[u8],
        index: usize,
    ) -> Result<Self, String> {
        let (pin, block) = pinned_genesis(files)?;
        if profile.network != "devnet" || files.network.name != "devnet" || genesis != block {
            return Err("expected the pinned development chain".into());
        }
        heartwood_blockchain::check_pin(&NetworkRules::new(files, &pin), &pin, genesis)
            .map_err(|e| e.to_string())?;
        let options = Arc::new(options(profile)?);
        let peers = peers::load(&profile.paths.config).map_err(|e| e.to_string())?;
        let (local, address, expected) = select(&options, &peers, index)?;
        tls::refuse_key_log().map_err(|e| e.to_string())?;
        let key = super::relay::open_node_key(
            &profile.paths.config,
            &profile.network,
            &profile.token,
            &crate::unlock::Unlocker::new(None),
        )
        .map_err(|e| e.to_string())?;
        let identity = NodeIdentity::new(key);
        if identity.node_id() == expected {
            return Err("a node cannot donate to itself".into());
        }
        let hello = exchange(
            files,
            identity.node_id(),
            expected,
            options.minimum_versions.clone(),
        )?;
        let client = TlsProfile::client_pinned(&identity, expected).map_err(|e| e.to_string())?;
        let open = tls::wss(Arc::new(client), Some(local));
        // Recheck on reconnect too. The connection never falls back to another key.
        let guard = Arc::clone(&options);
        let dial: heartwood_p2p::transport::Dial = Arc::new(move |at| {
            if at != address || !allowed(&guard, at.ip()) {
                return Box::pin(async { Err(std::io::Error::other("history donor denied")) });
            }
            open(at)
        });
        let connector = Connector::over(dial, Arc::new(move |_| Some(hello.clone())));
        Ok(Self {
            address,
            rules: Rules::from_options(&options),
            options,
            connector,
        })
    }

    pub(super) fn minimum_versions(&self) -> &[String] {
        &self.options.minimum_versions
    }

    // The request carries the height. The importer checks the parent id,
    // settings, proofs and endpoints on the raw reply before advancing.
    pub(crate) async fn fetch(
        &self,
        parent: (u32, [u8; 32]),
        limit: u32,
    ) -> Result<Vec<u8>, String> {
        let from = parent.0.checked_add(1).ok_or("history height overflow")?;
        let headers = Headers::new(VERSION, 0).map_err(|e| e.to_string())?;
        let payload = history::request(from, limit, &headers).ok_or("invalid history range")?;
        let route = RouteId::GetBlocks;
        let ip = self.address.ip();
        while let Some(wait) = self.rules.throttle(ip, route, Instant::now()) {
            sleep(wait).await;
        }
        if !allowed(&self.options, ip) {
            self.connector.disconnect(ip);
            return Err("history donor denied".into());
        }
        self.connector
            .emit(
                self.address,
                route,
                payload,
                self.options.get_blocks_timeout,
                limits::MAX_MESSAGE_BYTES,
            )
            .await
            .map_err(|e| e.to_string())
    }
}

impl Drop for Donor {
    fn drop(&mut self) {
        self.connector.disconnect(self.address.ip());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_p2p::devnet::Addressing;
    use heartwood_p2p_wire::hello;
    use serde_json::json;

    #[test]
    fn selection_is_by_list_index_with_no_unpinned_or_outside_fallback() {
        let address = "127.0.0.2".parse().unwrap();
        let mut options = P2pOptions {
            addressing: Addressing::Alias { address },
            host: address,
            remote_access: vec!["127.0.0.3".into()],
            ..P2pOptions::default()
        };
        let peer = |ip: &str, byte: &str| json!({"ip":ip,"port":2900,"nodeId":byte.repeat(32)});
        let mut peers = peers::parse(
            &json!({"list":[
                peer("127.0.0.4","04"), peer("127.0.0.5","05"),
            ]})
            .to_string(),
        )
        .unwrap();
        let select_second = |options: &P2pOptions, peers: &PeersFile| select(options, peers, 1);
        let (_, at, id) = select_second(&options, &peers).unwrap();
        assert_eq!(at, "127.0.0.5:2900".parse().unwrap());
        assert_eq!(id, NodeId([5; 32]));
        assert!(select(&options, &peers, 2).is_err());
        let saved = peers.clone();
        for refused in ["127.0.0.2", "127.0.0.3", "127.0.0.4", "192.0.2.7"] {
            peers.list[1].ip = refused.into();
            assert!(select_second(&options, &peers).is_err());
        }
        peers = saved.clone();
        peers.list[1].node_id = None;
        assert!(select_second(&options, &peers).is_err());
        options.blacklist.push("127.0.0.*".into());
        assert!(select_second(&options, &saved).is_err());
        options.blacklist.clear();
        options.addressing = Addressing::Off;
        assert!(select_second(&options, &saved).is_err());
    }

    #[test]
    fn hello_requires_the_pinned_id_chain_and_exact_known_activation() {
        let (_, network) = crate::app::testing::devnet();
        let milestones_text = json!({"milestones":[
            {"height":1,"activeValidators":5,"blockTime":8,"protocolVersion":2},
            {"height":36_000,"protocolVersion":3,"p2p.minimumVersions":[">=0.2.0"]}
        ]})
        .to_string();
        let files = CryptoFiles {
            milestones: heartwood_crypto::Milestones::load(&milestones_text, network.hrp).unwrap(),
            milestones_text,
            network,
            genesis: json!({}),
        };
        let h = exchange(
            &files,
            NodeId([1; 32]),
            NodeId([2; 32]),
            vec![">=0.1.0".into()],
        )
        .unwrap();
        let check = |peer: &Hello| (h.check)(&hello::encode(peer).unwrap());
        let mut peer = hello::decode(&h.send).unwrap();
        assert_eq!(peer.next, Some((36_000, 3)));
        assert_eq!(check(&peer), Err(HelloRefusal::NodeId));
        peer.node_id = [2; 32];
        check(&peer).unwrap();
        peer.next = Some((37_000, 3));
        assert_eq!(check(&peer), Err(HelloRefusal::IncompatibleProtocol));
        peer.next = None;
        peer.protocol_version = 3;
        check(&peer).unwrap();
        peer.version = "0.1.0".into();
        assert_eq!(check(&peer), Err(HelloRefusal::IncompatibleProtocol));
        peer.genesis_hash = [0; 32];
        assert_eq!(check(&peer), Err(HelloRefusal::Genesis));
    }

    #[cfg(feature = "devnet")]
    #[tokio::test]
    async fn pinned_tls_binds_the_profile_alias_and_sends_only_history_after_hello() {
        use crate::app::testing::{Tree, genesis};
        use heartwood_p2p::server::listener::{self, Frame, Upgrade};
        use heartwood_p2p_wire::nes::{Heartbeat, Message};
        use heartwood_primitives::mldsa::MlDsaSeed;
        use std::fs;
        use zeroize::Zeroizing;

        let tree = Tree::of("history-peer", genesis(1));
        let config = tree.config();
        let local = "127.0.0.2";
        let ours = heartwood_cli::node_key::generate(&config, false).unwrap();
        let peer = NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([7; 32]))));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let deny = config.join("deny");
        fs::write(&deny, "").unwrap();
        let path = config.join("app.json");
        let mut app: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let plugins = app["relay"]["plugins"].as_array_mut().unwrap();
        let p2p = plugins
            .iter_mut()
            .find(|p| p["package"] == "heartwood-p2p")
            .unwrap();
        p2p["options"] = json!({
            "remoteAccess":[local],
            "devnet":{"addressing":"alias","address":local,"denyFile":deny}
        });
        fs::write(path, app.to_string()).unwrap();
        fs::write(config.join(".env"), format!("HEARTWOOD_P2P_HOST={local}\n")).unwrap();
        tree.peers(&[json!({"ip":"127.0.0.1","port":port,"nodeId":peer.node_id().to_string()})]);
        let relay = tree.load();
        let profile = Instance {
            token: relay.token,
            network: relay.network,
            role: heartwood_cli::Role::Relay,
            paths: relay.paths,
        };
        let block = &tree.genesis.block;
        let client = Donor::new(&profile, &relay.crypto, &block.bytes, 0).unwrap();
        let parent = (1, *block.id.as_bytes());
        let answer = b"HIST\x01provisional".to_vec();
        let serve = async {
            let (stream, remote) = listener.accept().await.unwrap();
            assert_eq!(remote.ip().to_string(), local);
            let server = TlsProfile::server(&peer, Arc::new(tls::AnyNode)).unwrap();
            let (stream, key) = tls::accept(Arc::new(server), stream, tls::HANDSHAKE_LIMIT)
                .await
                .unwrap();
            assert_eq!(key, NodeId::of(&ours.public));
            let Upgrade::Open(mut reader, writer) = listener::upgrade(Box::new(stream)).await
            else {
                panic!("expected a WebSocket");
            };
            let Frame::Binary(bytes) = reader.next().await else {
                panic!("missing hello")
            };
            let first = Message::parse(&bytes).unwrap();
            let mut node = hello::decode(&first.payload).unwrap();
            assert_eq!(
                (node.node_id, node.p2p_port, node.genesis_hash),
                (key.0, 0, parent.1)
            );
            node.node_id = peer.node_id().0;
            let beat = Heartbeat {
                interval: 15000,
                timeout: 5000,
            };
            let mut reply = Message::server_hello(first.id, beat, "test".into());
            reply.payload = hello::encode(&node).unwrap();
            writer.binary(&reply.encode().unwrap(), true);
            let Frame::Binary(bytes) = reader.next().await else {
                panic!("missing request")
            };
            let request = Message::parse(&bytes).unwrap();
            let payload = history::request(2, 8, &Headers::new(VERSION, 0).unwrap()).unwrap();
            let wanted = Message::request(request.id, RouteId::GetBlocks, payload);
            assert_eq!(request, Message::parse(&wanted.encode().unwrap()).unwrap());
            let response = Message::response(request.id, answer.clone());
            writer.binary(&response.encode().unwrap(), true);
            writer
        };
        let (reply, _open) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(client.fetch(parent, 8), serve)
        })
        .await
        .unwrap();
        assert_eq!(reply.unwrap(), answer);
        fs::write(deny, "127.0.0.1\n").unwrap();
        assert_eq!(
            client.fetch(parent, 8).await.unwrap_err(),
            "history donor denied"
        );
    }
}
