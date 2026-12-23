//! Public requests through the server checks and the relay's callback, with in-memory dials.

use super::MonitorSide;
use crate::VERSION;
use crate::app::chain::OnlineRecord;
use crate::app::testing::{Node, devnet, node};
use crate::app::transport::{KnownIds, dial, peer_dial};
use heartwood_kernel::{Clock, SystemClock};
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::seams::PeerAcceptor;
use heartwood_p2p::server::ban_hammer::BanHammer;
use heartwood_p2p::server::plugins::{PluginParts, Plugins};
use heartwood_p2p::server::seams::{SessionId, SocketClosed};
use heartwood_p2p::testing::server::{FakeChain, FakeNode, StubHandlers};
use heartwood_p2p::testing::{MockPeer, ServedChain};
use heartwood_p2p::tls::{DialExpecting, NodeId, PeerKeys, PeerPins};
use heartwood_p2p::transport::Dial;
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::view::NoEvents;
use heartwood_p2p::{
    AcceptOptions, Communicator, CommunicatorParts, Connector, MonitorParts, NetworkMonitor,
    P2pOptions, PeerProcessor, PeerRepository, PeerVerifier, ProcessorParts, ServerOptions,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::Handle;

fn server(
    node: &Node,
    connector: Connector,
    ids: Arc<KnownIds>,
) -> (Plugins, Arc<impl PeerAcceptor>) {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let options = Arc::new(P2pOptions {
        version: VERSION.to_owned(),
        ..P2pOptions::default()
    });
    let rules = Arc::new(Rules::from_options(&options));
    let repository = Arc::new(PeerRepository::new());
    let client = Arc::new(
        Communicator::new(CommunicatorParts {
            transport: Arc::new(connector),
            verifier: Arc::new(PeerVerifier::new(
                node.view.clone(),
                node.view.clone(),
                clock.clone(),
            )),
            rules: rules.clone(),
            repository: repository.clone(),
            chain: node.view.clone(),
            online: Arc::new(OnlineRecord(Arc::default())),
            attestations: Default::default(),
            events: Arc::new(NoEvents),
            options: options.clone(),
            clock: clock.clone(),
            runtime: Handle::current(),
        })
        .unwrap(),
    );
    let acceptor = Arc::new(
        PeerProcessor::new(ProcessorParts {
            client: client.clone(),
            rules: rules.clone(),
            repository: repository.clone(),
            events: Arc::new(NoEvents),
            options: options.clone(),
            interfaces: vec![],
            clock: clock.clone(),
        })
        .with_discovery_ids(ids),
    );
    let monitor = Arc::new(NetworkMonitor::new(MonitorParts {
        client,
        acceptor: acceptor.clone(),
        rules,
        repository: repository.clone(),
        chain: node.view.clone(),
        events: Arc::new(NoEvents),
        options: options.clone(),
        clock: clock.clone(),
        sampler: Sampler::seeded(1),
        runtime: Handle::current(),
    }));
    let (milestones, network) = devnet();
    let server = Plugins::new(PluginParts {
        options: Arc::new(ServerOptions::from_p2p(&options)),
        node: Arc::new(FakeNode::new(
            FakeChain::at(1, milestones, network).unwrap(),
        )),
        peers: Arc::new(MonitorSide {
            monitor,
            repository,
            acceptor: acceptor.clone(),
            keys: Arc::new(PeerKeys::new()),
            clock: clock.clone(),
            runtime: Handle::current(),
        }),
        handlers: Arc::new(StubHandlers::default()),
        ban_hammer: Arc::new(BanHammer::new(10, vec![])),
        clock,
    });
    (server, acceptor)
}

async fn request(server: &Plugins, ip: IpAddr, session: u64) {
    let payload = ClientRequest::GetStatus.encode(&Headers::new(VERSION, 4002).unwrap());
    let answer = server
        .handle(
            Some(RouteId::GetStatus),
            payload,
            ip,
            SessionId(session),
            SocketClosed::never(),
        )
        .await;
    answer.result.unwrap();
    // The paused clock advances once the spawned acceptance and its in-memory I/O are idle.
    tokio::time::sleep(Duration::from_millis(1)).await;
}

#[tokio::test(start_paused = true)]
async fn public_callbacks_reuse_sessions_and_honor_listed_ids_over_hints() {
    let node = node("peer-callback");
    let chain = ServedChain {
        blocks: vec![(*node.genesis.block).clone()],
        attestations: vec![],
        peers: vec![],
        empty_first_get_blocks: false,
    };
    let peer = MockPeer::serving("127.0.0.1".parse().unwrap(), chain)
        .await
        .unwrap();
    let local = peer.address();
    let memory = MockPeer::dial(&[&peer]);
    let plain: Dial = Arc::new(move |_| memory(local));
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let seen = attempts.clone();
    let expecting: DialExpecting = Arc::new(move |address, id| {
        seen.lock().unwrap().push((address.ip(), id));
        Box::pin(async { Err(std::io::Error::other("different key")) })
    });
    let known = Arc::new(KnownIds::new());
    let pins = Arc::new(PeerPins::default());
    let callback = peer_dial(
        plain.clone(),
        expecting.clone(),
        pins.clone(),
        known.clone(),
        false,
    );
    let connector = Connector::with_dial(dial(plain, expecting, pins, known.clone()))
        .with_callback_dial(callback);
    let (server, acceptor) = server(&node, connector, known.clone());

    let ip = "198.18.0.1".parse().unwrap();
    known.learn(ip, NodeId([1; 32]));
    request(&server, ip, 1).await;
    assert!(server.peers().is_peer(ip));
    assert!(!server.peers().is_trusted(ip));
    server.peers().mark_stale(ip);
    request(&server, ip, 1).await;
    assert_eq!((peer.connections(), peer.requests().len()), (1, 2));

    let listed = "198.18.0.2".parse().unwrap();
    let required = NodeId([2; 32]);
    known.list(listed, required);
    request(&server, listed, 2).await;
    assert!(!server.peers().is_peer(listed));
    assert_eq!(*attempts.lock().unwrap(), [(listed, required)]);
    assert_eq!(peer.connections(), 1);

    // Ordinary discovery still tries its learned pin. The next eligible acceptance can
    // recover even when a different hint arrives after the cooldown.
    let next: IpAddr = "198.18.0.3".parse().unwrap();
    let candidate = || PeerAddress {
        ip: next.to_string(),
        port: 4002,
    };
    let options = |id| AcceptOptions {
        dialled: true,
        discovery_id: Some([id; 32]),
        ..Default::default()
    };
    acceptor.validate_and_accept(candidate(), options(3)).await;
    assert!(!server.peers().is_peer(next));
    assert_eq!(peer.connections(), 1);
    tokio::time::advance(Duration::from_secs(120)).await;
    acceptor.validate_and_accept(candidate(), options(4)).await;
    assert!(server.peers().is_trusted(next));
    assert_eq!(peer.connections(), 2);
    assert_eq!(
        *attempts.lock().unwrap(),
        [(listed, required), (next, NodeId([3; 32]))]
    );
}
