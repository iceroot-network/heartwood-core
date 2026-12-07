//! A frozen devnet relay (`devnet.frozen`, feature `devnet`): the test peer that serves a copy of
//! a branch as it is. It takes no block, no tip and no page from any peer, a block posted to it is
//! answered `false` and never handed to the node, transactions posted to it are answered with no
//! accepted id and never reach the pool, and it still serves its own store: its status,
//! its common blocks and its blocks, as any relay does. Each case is run without the freeze as
//! well, so that every assertion about the freeze can fail.
//!
//! Every block is built with the production encoders and signed once by its producer's key, every
//! request is a stock client's or one the client sends, and every reply is the production
//! controllers' answer. Nothing is crafted, cut or changed after signing.

#![cfg(all(feature = "devnet", feature = "difftest"))]

mod chain_support;
mod server_support;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use chain_support::served_node::{ListedPeers, ServedNode, connector, controllers_with, serve};
use chain_support::*;
use heartwood_kernel::{Clock, ManualClock};
use heartwood_p2p::diversity::Sampler;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::monitor::{DownloadPolicy, PageRefused};
use heartwood_p2p::node_services::PeerSide;
use heartwood_p2p::seams::PeerAcceptor;
use heartwood_p2p::server::controllers::Controllers;
use heartwood_p2p::server::seams::{RouteHandlers, ServerRequest, SessionId};
use heartwood_p2p::utils::rules::Rules;
use heartwood_p2p::view::{NoEvents, OnlineSink};
use heartwood_p2p::{
    AcceptOptions, ChainView, Communicator, CommunicatorParts, Connector, MonitorParts,
    NetworkMonitor, P2pOptions, Peer, PeerRepository, PeerVerifier, SharedPeer, Verification,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::get_blocks_decode_response;
use heartwood_p2p_wire::codecs::transactions::post_transactions_decode_response;
use heartwood_p2p_wire::messages::Proto;
use heartwood_p2p_wire::messages::blocks::{GetBlocksRequest, PostBlockResponse};
use heartwood_p2p_wire::messages::peer::{GetCommonBlocksRequest, GetCommonBlocksResponse};
use heartwood_p2p_wire::messages::shared::Headers as WireHeaders;
use heartwood_p2p_wire::replies::PeerAddress;
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use heartwood_primitives::{Address, hex, mldsa};
use server_support::{START_MS, VERSION, options as server_options};

/// Where the served peer lives.
fn at() -> IpAddr {
    IpAddr::from([192, 0, 2, 1])
}

/// The address the server sees the client come from, and the caller of a direct request.
fn source() -> IpAddr {
    IpAddr::from([192, 0, 2, 200])
}

/// The p2p options of the node under test: frozen or not.
fn options(frozen: bool) -> P2pOptions {
    P2pOptions {
        version: VERSION.to_owned(),
        frozen,
        ..P2pOptions::default()
    }
}

struct Online;

impl OnlineSink for Online {
    fn set_version(&self, _validator: Address, _round: u32, _version: String) {}
}

struct NoAcceptor;

impl PeerAcceptor for NoAcceptor {
    fn validate_peer_ip(&self, _peer: &mut PeerAddress, _options: AcceptOptions) -> bool {
        false
    }
    async fn validate_and_accept(&self, _peer: PeerAddress, _options: AcceptOptions) {}
}

type Client = Communicator<Connector, PeerVerifier, Rules>;

/// A node at the tip of `ours`, frozen or not, whose monitor knows one peer at [`at`]: a relay
/// that serves `theirs` through the production controllers over real TLS.
struct Watcher {
    monitor: NetworkMonitor<Client, NoAcceptor, Rules>,
    served: Arc<ServedNode>,
    clock: Arc<ManualClock>,
}

async fn watcher(
    ours: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
    theirs: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
    frozen: bool,
) -> Watcher {
    mldsa::selftest::run().expect("the start-up self-test passes");
    let served = Arc::new(ServedNode::new(theirs.clone()));
    let mut servers = HashMap::new();
    servers.insert(at(), serve(&served, server_options(), vec![]).await);
    let chain = Arc::new(TestChain::new(ours));
    let clock = Arc::new(ManualClock::new(START_MS));
    let repository = Arc::new(PeerRepository::new());
    let options = Arc::new(options(frozen));
    let verifier = PeerVerifier::new(chain.clone(), chain.clone(), clock.clone());
    let client = Communicator::new(CommunicatorParts {
        transport: Arc::new(connector(servers, source())),
        verifier: Arc::new(verifier),
        rules: Arc::new(Rules::new(100, 25)),
        repository: Arc::clone(&repository),
        chain: chain.clone(),
        online: Arc::new(Online),
        attestations: heartwood_p2p::attestation::AttestationStore::new(),
        events: Arc::new(NoEvents),
        options: Arc::clone(&options),
        clock: clock.clone(),
        runtime: tokio::runtime::Handle::current(),
    })
    .expect("the options name a version");
    // The peer as the node knows it after a status and a verification: plain values.
    let peer = SharedPeer::new(Peer::new(at(), 4002));
    let tip = theirs.last().expect("a tip");
    peer.with(|p| {
        p.state = Some(state_of(tip));
        // The verification was made against this very tip: a status claim counts only then.
        p.verified_tip = Some(tip.id);
        p.verification = Some(Verification {
            my_height: 3,
            their_height: tip.height(),
            highest_common_height: 2,
        });
    });
    repository.set(peer);
    let view: Arc<dyn ChainView> = chain;
    let wall: Arc<dyn Clock> = clock.clone();
    let monitor = NetworkMonitor::new(MonitorParts {
        client: Arc::new(client),
        acceptor: Arc::new(NoAcceptor),
        rules: Arc::new(Rules::new(100, 25)),
        repository,
        chain: view,
        events: Arc::new(NoEvents),
        options,
        clock: wall,
        sampler: Sampler::from_os().expect("a random source"),
        runtime: tokio::runtime::Handle::current(),
    })
    .with_download_policy(DownloadPolicy {
        chunk: 10,
        ..DownloadPolicy::NODE
    });
    Watcher {
        monitor,
        served,
        clock,
    }
}

impl Watcher {
    /// The peer posted `block` of its chain, whose parent is the node's block at `common`.
    fn posted(&self, block: &heartwood_p2p::chain::ChainBlock, common: u32) {
        let now = self.clock.now_ms();
        let posted = (&block.header, block.id);
        self.monitor.note_posted_claim(at(), posted, common, now);
    }
}

#[tokio::test(start_paused = true)]
async fn a_frozen_relay_names_no_tip_claim_and_downloads_no_block() {
    let theirs = chain(40, 0);
    let ours = theirs[..3].to_vec();
    for frozen in [false, true] {
        let watcher = watcher(ours.clone(), theirs.clone(), frozen).await;
        watcher.posted(&theirs[3], 3);
        let claims = watcher.monitor.tip_claims();
        let downloaded = (watcher.monitor)
            .download_blocks_from_height(3, 3, true, None, false)
            .await;
        let page = watcher.monitor.fetch_page(at(), 3, 10).await;
        let one = watcher.monitor.download_block_at_height(at(), 4).await;
        let one = one.expect("no request fails");
        if frozen {
            assert!(claims.is_empty(), "{claims:?}");
            assert!(downloaded.is_empty());
            assert!(matches!(page, Err(PageRefused::Unavailable(_))), "{page:?}");
            assert!(one.is_none());
            assert_eq!(watcher.served.block_requests(), 0, "nothing was asked");
        } else {
            // The verified peer and its post: two claims.
            assert_eq!(claims.len(), 2, "{claims:?}");
            // One peer: one chunk of ten.
            let heights: Vec<u32> = downloaded.iter().map(|block| block.height()).collect();
            assert_eq!(heights, (4..=13).collect::<Vec<u32>>());
            let page = page.expect("a page of the named peer");
            let heights: Vec<u32> = page.iter().map(|block| block.height()).collect();
            assert_eq!(heights, (4..=13).collect::<Vec<u32>>());
            assert_eq!(one.map(|block| block.height()), Some(4));
            assert!(watcher.served.block_requests() > 0);
        }
    }
}

/// The controllers of a node that stores `blocks`, frozen or not, and its peer side.
fn relay(
    blocks: Vec<Arc<heartwood_p2p::chain::ChainBlock>>,
    frozen: bool,
) -> (Arc<ServedNode>, Arc<ListedPeers>, Controllers) {
    let node = Arc::new(ServedNode::new(blocks));
    let peers = Arc::new(ListedPeers::default());
    let side = Arc::clone(&peers) as Arc<dyn PeerSide>;
    let hidden = HiddenPeers::new([]);
    let controllers = controllers_with(&node, side, Arc::default(), hidden, options(frozen));
    (node, peers, controllers)
}

async fn ask(controllers: &Controllers, route: RouteId, payload: Vec<u8>) -> Vec<u8> {
    let request = ServerRequest {
        payload,
        ip: source(),
        session: SessionId(1),
        from_forger: false,
        node_id: None,
    };
    (controllers.handle(route, request).await).expect("an answer")
}

fn headers() -> Headers {
    Headers::new(VERSION, 4002).unwrap()
}

fn wire_headers() -> Option<WireHeaders> {
    Some(WireHeaders {
        version: Some(VERSION.to_owned()),
        port: Some(4002),
        ..WireHeaders::default()
    })
}

#[tokio::test]
async fn a_frozen_relay_does_not_hand_a_posted_block_to_the_node() {
    let ours = chain(9, 0);
    // The next block of the same chain, by the producer of its slot.
    let next = extend(ours.clone(), 10, 0, |_| None)
        .pop()
        .expect("block 10");
    assert_eq!(next.height(), 10);
    for frozen in [false, true] {
        let (node, peers, controllers) = relay(ours.clone(), frozen);
        let payload = ClientRequest::PostBlock {
            block: next.bytes.clone(),
        }
        .encode(&headers());
        let answer = ask(&controllers, RouteId::PostBlock, payload).await;
        let answer = PostBlockResponse::decode(&answer).unwrap();
        let answer = (answer.status.unwrap(), answer.height.unwrap());
        let handed: Vec<_> = node.incoming().iter().map(|(block, _)| block.id).collect();
        assert!(peers.posted.lock().unwrap().is_empty(), "no claim");
        if frozen {
            assert_eq!(answer, (false, 9), "not taken");
            assert!(handed.is_empty(), "nothing handed to the node");
        } else {
            assert_eq!(answer, (true, 9));
            assert_eq!(handed, [next.id]);
        }
    }
}

/// A transfer of one ROOT unit from the account of seed `index` to the address of validator 2,
/// built and signed once by the production builder and signer in the chain's scope.
fn transfer(index: u8) -> Vec<u8> {
    use heartwood_crypto::transactions::builders::Builder;
    use heartwood_crypto::transactions::{MemberKey, TxRules, public_key_of};
    use heartwood_primitives::{Amount, AnySecretKey, MlDsaSeed, SigningContext, SigningScope};

    let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(zeroize::Zeroizing::new(seed(
        index, 0,
    ))));
    let sender = Address::from_public_key(&public_key_of(&secret));
    let scope = SigningScope {
        chain: identity(),
        context: SigningContext::Chain,
    };
    let rules = TxRules::default();
    let fee = Amount::new(9_875_000_000_000_000);
    let builder = Builder::new(sender, 1, fee, &scope, &rules);
    let unsigned = builder.transfer(&[(address(2), Amount::new(1))]).unwrap();
    let key = MemberKey {
        member: 0,
        secret: &secret,
    };
    let signed = builder.sign(&unsigned, &[key]).unwrap();
    signed.bytes().to_vec()
}

#[tokio::test]
async fn a_frozen_relay_takes_no_posted_transaction() {
    let ours = chain(9, 0);
    let posted = vec![transfer(1), transfer(3)];
    for frozen in [false, true] {
        let (node, _peers, controllers) = relay(ours.clone(), frozen);
        let payload = ClientRequest::PostTransactions {
            transactions: posted.clone(),
        }
        .encode(&headers());
        let answer = ask(&controllers, RouteId::PostTransactions, payload).await;
        let accepted = post_transactions_decode_response(&answer).unwrap();
        if frozen {
            // The answer of a post whose transactions the pool takes none of; nothing reached it.
            assert!(accepted.is_empty(), "{accepted:?}");
            assert!(node.posted().is_empty(), "nothing handed to the pool");
            assert!(node.posted_from().is_empty());
        } else {
            assert_eq!(accepted.len(), 2, "{accepted:?}");
            assert_eq!(node.posted(), posted);
            assert_eq!(node.posted_from(), [source()]);
        }
    }
}

#[tokio::test]
async fn a_frozen_relay_still_serves_its_store() {
    let ours = chain(9, 0);
    for frozen in [false, true] {
        let (_node, _peers, controllers) = relay(ours.clone(), frozen);
        // getStatus: the header of its own tip.
        let status = server_support::status_request(VERSION);
        let answer = ask(&controllers, RouteId::GetStatus, status).await;
        let status = heartwood_p2p_wire::codecs::peer::get_status_decode_response(&answer);
        let tip = &ours.last().unwrap().header;
        let tip = heartwood_crypto::blocks::encode_header(tip).unwrap();
        assert_eq!(status.unwrap().header, tip);
        // getCommonBlocks: the highest of the ids it holds.
        let ids = [5, 9, 7].map(|height: usize| hex::encode(ours[height - 1].id.as_bytes()));
        let common = GetCommonBlocksRequest {
            ids: ids.to_vec(),
            headers: wire_headers(),
            ..GetCommonBlocksRequest::default()
        };
        let answer = ask(&controllers, RouteId::GetCommonBlocks, common.encode()).await;
        let common = GetCommonBlocksResponse::decode(&answer).unwrap().common;
        let common = common.map(|c| (c.height.unwrap(), c.id.unwrap()));
        assert_eq!(common, Some((9, ids[1].clone())));
        // getBlocks: its stored blocks, byte for byte.
        let request = GetBlocksRequest {
            last_block_height: Some(1),
            block_limit: Some(400),
            serialised: Some(true),
            headers: wire_headers(),
            ..GetBlocksRequest::default()
        };
        let answer = ask(&controllers, RouteId::GetBlocks, request.encode()).await;
        let listed = get_blocks_decode_response(&answer).unwrap();
        let served: Vec<&[u8]> = listed.iter().map(|listed| &listed.block[..]).collect();
        let stored: Vec<&[u8]> = ours[1..].iter().map(|block| &block.bytes[..]).collect();
        assert_eq!(served, stored);
    }
}

#[test]
fn a_frozen_relay_is_refused_off_a_devnet_and_without_devnet_addressing() {
    use heartwood_p2p::devnet::{Addressing, guard};

    let address: IpAddr = "127.11.8.16".parse().unwrap();
    let frozen = P2pOptions {
        host: address,
        addressing: Addressing::Alias { address },
        remote_access: vec!["127.11.8.116".to_owned()],
        frozen: true,
        ..P2pOptions::default()
    };
    assert_eq!(guard(&frozen, "devnet"), Ok(()));
    assert_eq!(guard(&frozen, "devnet-f"), Ok(()));
    for network in ["testnet", "mainnet", "mydevnet", "iceroot"] {
        let refused = guard(&frozen, network).unwrap_err().to_string();
        assert!(refused.contains("devnet.frozen"), "{network}: {refused}");
    }
    let off = P2pOptions {
        addressing: Addressing::Off,
        ..frozen.clone()
    };
    let refused = guard(&off, "devnet").unwrap_err().to_string();
    assert!(refused.contains("devnet.frozen"), "{refused}");
    let thawed = P2pOptions {
        frozen: false,
        addressing: Addressing::Off,
        ..frozen
    };
    assert_eq!(guard(&thawed, "testnet"), Ok(()));
}
