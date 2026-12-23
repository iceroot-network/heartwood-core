//! The communicator over a scripted transport, a verifier and peer rules that stand in for the
//! real ones, on tokio's paused clock: each route's request, receive limit and timeout, the error
//! classes and the sequential-error disconnect, the throttle, the postBlock height, the oversize
//! unconfirmed reply, the postTransactions queues, the ping and its attestations, and the
//! verifier's two requests.
//!
//! The same cases over the real peer rules are the `integration` tests at the end; the
//! communicator over the real connector and the production server is `client_sync.rs`.
//!
//! The replies are encoded by the wire codecs from valid parts and the blocks and attestations
//! carry real signatures. A failure is an error the transport reports; the cases that need a cut
//! or garbled body are not written here.

#![cfg(all(feature = "node", feature = "difftest"))]

mod attestation_support;
mod chain_support;
mod peer_fakes;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chain_support::{
    address, block_with_body, identity, milestones_with_max_transactions, producer_of, seed,
};
use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::Event;
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::communicator::BlocksRequest;
use heartwood_p2p::errors::{DownloadError, PingError, VerificationStopped};
use heartwood_p2p::peer::FastVerification;
use heartwood_p2p::seams::{PeerClient, VerifierLink};
use heartwood_p2p::{ChainView, DownloadedBlock, P2pOptions, SessionError, Verification};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::{self, ListedBlock};
use heartwood_p2p_wire::codecs::peer as peer_codecs;
use heartwood_p2p_wire::codecs::transactions::{self, WithTransactions};
use heartwood_p2p_wire::errors::RequestError;
use heartwood_p2p_wire::limits;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::messages::peer::{Common, GetCommonBlocksResponse, Peer as ListedPeer};
use heartwood_p2p_wire::messages::transactions::GetUnconfirmedTransactionsResponse;
use heartwood_p2p_wire::replies::{CommonBlock, DiscoveryCandidate, PeerAddress};
use heartwood_p2p_wire::requests::ClientRequest;
use peer_fakes::*;
use tokio::time::Instant;

const SMALL: usize = limits::SMALL_REPLY;
const LARGE: usize = limits::MAX_MESSAGE_BYTES;
/// The receive limit of getUnconfirmedTransactions at the default block parameters.
fn pool_limit() -> usize {
    limits::unconfirmed_reply_limit(
        limits::DEFAULT_MAX_PAYLOAD,
        limits::DEFAULT_MAX_TRANSACTIONS,
    )
}

fn peers_reply(peers: &[(&str, u32)]) -> Vec<u8> {
    let peers: Vec<ListedPeer> = peers
        .iter()
        .map(|(ip, port)| ListedPeer {
            ip: Some((*ip).to_owned()),
            port: Some(*port),
            ..ListedPeer::default()
        })
        .collect();
    peer_codecs::get_peers_encode_response(&peers)
}

fn listed(block: &ChainBlock) -> ListedBlock {
    ListedBlock {
        block: block.bytes.clone(),
    }
}

fn blocks_reply(blocks: &[ListedBlock]) -> Vec<u8> {
    blocks::get_blocks_encode_response(blocks)
}

/// A reply with block `height` of the chain.
fn one_block(height: u32) -> Vec<u8> {
    blocks_reply(&[listed(&block(height))])
}

fn unconfirmed_reply(count: usize) -> Vec<u8> {
    transactions::get_unconfirmed_transactions_encode_response(&WithTransactions {
        message: GetUnconfirmedTransactionsResponse {
            pool_size: Some(u32::try_from(count).unwrap()),
            ..GetUnconfirmedTransactionsResponse::default()
        },
        transactions: (0..count)
            .map(|i| vec![u8::try_from(i % 251).unwrap(); 3])
            .collect(),
    })
}

fn post_block_reply(height: Option<u32>) -> Vec<u8> {
    blocks::post_block_encode_response(&PostBlockResponse {
        status: Some(true),
        height,
        ..PostBlockResponse::default()
    })
}

fn stored(fixture: &Fixture, last: u8) -> heartwood_p2p::SharedPeer {
    let peer = peer(last);
    fixture.repository.set(peer.clone());
    peer
}

fn ids(count: u8) -> Vec<BlockId> {
    (1..=count).map(|i| BlockId::from_bytes([i; 32])).collect()
}

#[tokio::test(start_paused = true)]
async fn a_getblocks_without_its_own_timeout_takes_the_configured_one() {
    // The sync's download has no timeout of its own; a zero is none too.
    let options = P2pOptions {
        get_blocks_timeout: Duration::from_secs(20),
        ..options()
    };
    let fixture = Fixture::with(chain_at(10), options);
    let peer = stored(&fixture, 1);
    let timeouts = [None, Some(Duration::ZERO), Some(Duration::from_secs(2))];
    for timeout in timeouts {
        fixture
            .transport
            .answer(RouteId::GetBlocks, Answer::Bytes(one_block(6)));
        let request = BlocksRequest {
            timeout,
            ..BlocksRequest::after(5)
        };
        fixture
            .communicator
            .get_peer_blocks(&peer, request)
            .await
            .unwrap();
    }
    let sent: Vec<Duration> = (fixture.transport.sent().iter())
        .map(|sent| sent.timeout)
        .collect();
    let seconds = Duration::from_secs;
    assert_eq!(sent, [seconds(20), seconds(20), seconds(2)]);
}

#[tokio::test(start_paused = true)]
async fn each_route_sends_its_request_with_its_limit_and_timeout() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let transport = &fixture.transport;
    transport.answer(
        RouteId::GetPeers,
        Answer::Bytes(peers_reply(&[("192.0.2.9", 4002)])),
    );
    let common = GetCommonBlocksResponse {
        common: Some(Common {
            height: Some(3),
            id: Some("ab".repeat(32)),
            ..Common::default()
        }),
        ..GetCommonBlocksResponse::default()
    };
    for _ in 0..2 {
        let reply = peer_codecs::get_common_blocks_encode_response(&common);
        transport.answer(RouteId::GetCommonBlocks, Answer::Bytes(reply));
    }
    for _ in 0..2 {
        transport.answer(RouteId::GetBlocks, Answer::Bytes(one_block(6)));
    }
    transport.answer(
        RouteId::GetUnconfirmedTransactions,
        Answer::Bytes(unconfirmed_reply(2)),
    );
    transport.answer(RouteId::PostBlock, Answer::Bytes(post_block_reply(None)));
    let accept = transactions::post_transactions_encode_response(&["aa".repeat(32)]);
    transport.answer(RouteId::PostTransactions, Answer::Bytes(accept));

    let addresses = client.get_peers(&peer, true).await.unwrap();
    assert_eq!(
        addresses,
        [DiscoveryCandidate {
            address: PeerAddress {
                ip: "192.0.2.9".into(),
                port: 4002
            },
            node_id: None,
        }]
    );
    let expected = CommonBlock {
        height: 3,
        id: "ab".repeat(32),
    };
    let short = Duration::from_secs(2);
    assert_eq!(
        client.has_common_blocks(&peer, &ids(9), short).await,
        Some(expected.clone())
    );
    let long = Duration::from_secs(7);
    assert_eq!(
        client.has_common_blocks(&peer, &ids(1), long).await,
        Some(expected)
    );
    let full = client
        .get_peer_blocks(&peer, BlocksRequest::after(5))
        .await
        .unwrap();
    assert_eq!(full.len(), 1);
    assert_eq!(full[0].block, block(6));
    assert_eq!(full[0].ip, peer.ip());
    let own_timeout = BlocksRequest {
        timeout: Some(Duration::from_secs(2)),
        ..BlocksRequest::after(5)
    };
    client.get_peer_blocks(&peer, own_timeout).await.unwrap();
    let exclude = [TransactionId([7; 32])];
    assert_eq!(
        client
            .get_unconfirmed_transactions(&peer, &exclude)
            .await
            .len(),
        2
    );
    client.post_block(&peer, &block(11)).await;
    client.post_transactions(&peer, Arc::new(vec![vec![1, 2, 3]]));
    tokio::time::sleep(Duration::from_secs(1)).await;

    let seconds = Duration::from_secs;
    let sent: Vec<(RouteId, Duration, usize)> = transport
        .sent()
        .iter()
        .map(|sent| (sent.route, sent.timeout, sent.limit))
        .collect();
    assert_eq!(
        sent,
        [
            (RouteId::GetPeers, seconds(5), SMALL),
            (RouteId::GetCommonBlocks, seconds(2), SMALL),
            (RouteId::GetCommonBlocks, seconds(5), SMALL),
            (RouteId::GetBlocks, seconds(30), LARGE),
            (RouteId::GetBlocks, seconds(2), LARGE),
            (
                RouteId::GetUnconfirmedTransactions,
                seconds(10),
                pool_limit()
            ),
            (RouteId::PostBlock, seconds(10), SMALL),
            (RouteId::PostTransactions, seconds(10), SMALL),
        ]
    );
    assert!(
        transport
            .sent()
            .iter()
            .all(|sent| sent.address == peer.address())
    );
    let encoded = fixture.rules.encoded.lock().unwrap().clone();
    let non_zero = |n| std::num::NonZeroU32::new(n).unwrap();
    let limit = |n| heartwood_p2p_wire::requests::BlockLimit::new(n).unwrap();
    assert_eq!(encoded[0], ClientRequest::GetPeers);
    assert!(
        matches!(&encoded[1], ClientRequest::GetCommonBlocks { ids: sent } if sent.ids() == ids(9))
    );
    assert_eq!(
        encoded[3],
        ClientRequest::GetBlocks {
            last_block_height: non_zero(5),
            block_limit: limit(400),
            headers_only: false
        }
    );
    assert_eq!(
        encoded[5],
        ClientRequest::GetUnconfirmedTransactions {
            exclude: exclude.to_vec()
        }
    );
    assert!(
        matches!(&encoded[6], ClientRequest::PostBlock { block: sent } if *sent == block(11).bytes)
    );
    assert_eq!(
        encoded[7],
        ClientRequest::PostTransactions {
            transactions: vec![vec![1, 2, 3]]
        }
    );
    // Each request forgot the IP's last error first, and nothing failed.
    assert_eq!(
        transport
            .forgotten
            .load(std::sync::atomic::Ordering::SeqCst),
        8
    );
    assert!(transport.errors().is_empty());
    assert_eq!(peer.snapshot().sequential_errors, 0);
    assert_eq!(peer.snapshot().latency, Some(0));
}

#[tokio::test(start_paused = true)]
async fn requests_that_no_peer_can_answer_are_not_sent() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    // No common-block id, more than ten, a height or a limit of 0.
    assert_eq!(
        client
            .has_common_blocks(&peer, &[], Duration::from_secs(1))
            .await,
        None
    );
    assert_eq!(
        client
            .has_common_blocks(&peer, &ids(11), Duration::from_secs(1))
            .await,
        None
    );
    assert!(
        client
            .get_peer_blocks(&peer, BlocksRequest::after(0))
            .await
            .unwrap()
            .is_empty()
    );
    let none = BlocksRequest {
        block_limit: 0,
        ..BlocksRequest::after(3)
    };
    assert!(
        client
            .get_peer_blocks(&peer, none)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(fixture.transport.sent().is_empty());
    // A limit above 400 asks for 400, the most a server accepts; 1 and 400 go as they are.
    let asked = [1, 400, 401, 500, u32::MAX];
    for block_limit in asked {
        let reply = Answer::Bytes(blocks_reply(&[]));
        fixture.transport.answer(RouteId::GetBlocks, reply);
        let many = BlocksRequest {
            block_limit,
            ..BlocksRequest::after(3)
        };
        client.get_peer_blocks(&peer, many).await.unwrap();
    }
    let encoded = fixture.rules.encoded.lock().unwrap().clone();
    let limit = |request: &ClientRequest| match request {
        ClientRequest::GetBlocks { block_limit, .. } => Some(block_limit.get()),
        _ => None,
    };
    let wanted = [1, 400, 400, 400, 400].map(Some);
    assert_eq!(encoded.iter().map(limit).collect::<Vec<_>>(), wanted);
    assert_eq!(fixture.transport.sent()[0].limit, LARGE);
    // Every request carries the node's version: a communicator cannot be made without one.
    let unversioned = heartwood_p2p::P2pOptions {
        version: String::new(),
        ..options()
    };
    let made = Fixture::try_over(
        Transport::default(),
        Rules::default(),
        chain_at(10),
        unversioned,
    );
    assert_eq!(made.err(), Some(RequestError::EmptyVersion));
}

#[tokio::test(start_paused = true)]
async fn a_request_answered_with_nothing_fails_as_a_type_error() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let transport = &fixture.transport;
    // A hello in answer to getPeers: a TypeError, so the peer is disconnected and forgotten, and
    // it is a violation.
    let first = stored(&fixture, 1);
    transport.answer(RouteId::GetPeers, Answer::Fail(SessionError::NoPayload));
    assert_eq!(client.get_peers(&first, true).await, None);
    assert!(!fixture.repository.has(first.ip()));
    assert_eq!(transport.disconnected(), [first.ip()]);
    assert_eq!(transport.errors(), [(first.ip(), "TypeError")]);
    assert_eq!(first.snapshot().violations.len(), 1);
    // On getBlocks it is only counted: no peer is disconnected for it.
    let second = stored(&fixture, 2);
    transport.answer(RouteId::GetBlocks, Answer::Fail(SessionError::NoPayload));
    let blocks = client
        .get_peer_blocks(&second, BlocksRequest::after(1))
        .await;
    assert!(blocks.unwrap().is_empty());
    assert!(fixture.repository.has(second.ip()));
    assert_eq!(second.snapshot().sequential_errors, 1);
    assert_eq!(transport.disconnected(), [first.ip()]);
}

#[tokio::test(start_paused = true)]
async fn a_reply_hello_this_node_refused_leaves_its_code_on_the_peer_s_record() {
    use heartwood_p2p::errors::ProtocolError;
    use heartwood_p2p::handshake::HelloRefusal;
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let transport = &fixture.transport;
    // The peer is kept (a getBlocks error disconnects nobody), so its record can be read.
    let peer = stored(&fixture, 1);
    let refusal = HelloRefusal::ChainId;
    let refused = SessionError::Protocol(ProtocolError::Hello(refusal));
    transport.answer(RouteId::GetBlocks, Answer::Fail(refused));
    let blocks = client.get_peer_blocks(&peer, BlocksRequest::after(1)).await;
    assert!(blocks.unwrap().is_empty());
    let note = peer.snapshot().hello_refused.expect("the code is noted");
    assert_eq!(note.code, "chain_id_mismatch");
    // A refused hello is a violation of the peer, whose requests are then not made; a note on a
    // peer that has none is cleared by the next request the peer answers.
    let other = stored(&fixture, 2);
    other.with(|peer| peer.note_hello_refused("chain_id_mismatch", 1));
    transport.answer(RouteId::GetPeers, Answer::Bytes(peers_reply(&[])));
    assert_eq!(client.get_peers(&other, true).await, Some(vec![]));
    assert_eq!(other.snapshot().hello_refused, None);
}

#[tokio::test(start_paused = true)]
async fn a_refusal_code_is_noted_only_when_it_answers_the_hello() {
    use heartwood_p2p::handshake::{HELLO_REFUSED_STATUS, HelloRefusal};
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let transport = &fixture.transport;
    // A peer that accepted the hello and then answers an ordinary request with the status and
    // the text of a refusal has refused nothing: it is an error reply and nothing is noted.
    let accepted = stored(&fixture, 1);
    let ordinary = SessionError::Server {
        status: HELLO_REFUSED_STATUS,
        payload: HelloRefusal::ChainId.code().to_owned(),
    };
    transport.answer(RouteId::GetPeers, Answer::Fail(ordinary));
    assert_eq!(client.get_peers(&accepted, true).await, None);
    assert_eq!(accepted.snapshot().hello_refused, None);
    // The error that settles the hello with the peer's refusal is noted, as the peer's.
    let refused = stored(&fixture, 2);
    let answer = SessionError::HelloRefusedByPeer(HelloRefusal::Genesis);
    transport.answer(RouteId::GetPeers, Answer::Fail(answer));
    assert_eq!(client.get_peers(&refused, true).await, None);
    let note = refused.snapshot().hello_refused.expect("the code is noted");
    assert_eq!((note.code, note.by_peer), ("genesis_mismatch", true));
    assert!(refused.snapshot().violations.is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_error_class_decides_whether_the_peer_is_disconnected() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let transport = &fixture.transport;
    // A server error is of class Error: counted on every route, the peer is kept, and it is no
    // violation.
    let third = stored(&fixture, 3);
    let server = SessionError::Server {
        status: 500,
        payload: "boom".into(),
    };
    transport.answer(RouteId::GetPeers, Answer::Fail(server.clone()));
    assert_eq!(client.get_peers(&third, true).await, None);
    assert!(third.snapshot().violations.is_empty());
    transport.answer(RouteId::GetUnconfirmedTransactions, Answer::Fail(server));
    assert!(
        client
            .get_unconfirmed_transactions(&third, &[])
            .await
            .is_empty()
    );
    assert!(fixture.repository.has(third.ip()));
    assert_eq!(third.snapshot().sequential_errors, 2);

    // A reply that fails its schema resets the counter first, then counts: it never reaches 3.
    let fourth = stored(&fixture, 4);
    fourth.with(|peer| peer.sequential_errors = 2);
    fixture.rules.refuse(RouteId::GetPeers);
    transport.answer(RouteId::GetPeers, Answer::Bytes(peers_reply(&[])));
    assert_eq!(client.get_peers(&fourth, true).await, None);
    assert_eq!(fourth.snapshot().sequential_errors, 1);
    assert!(fixture.repository.has(fourth.ip()));
    let classes: Vec<&str> = transport.errors().iter().map(|(_, class)| *class).collect();
    assert_eq!(classes, ["Error", "Error", "CoreValidationError"]);
    assert!(transport.disconnected().is_empty());
}

#[tokio::test(start_paused = true)]
async fn three_failures_in_a_row_disconnect_and_forget_the_peer() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    // Two timeouts, a success that resets the counter, then three timeouts.
    let started = Instant::now();
    client.get_peers(&peer, true).await;
    client.get_peers(&peer, true).await;
    assert_eq!(peer.snapshot().sequential_errors, 2);
    fixture
        .transport
        .answer(RouteId::GetPeers, Answer::Bytes(peers_reply(&[])));
    assert_eq!(client.get_peers(&peer, true).await, Some(vec![]));
    assert_eq!(peer.snapshot().sequential_errors, 0);
    for expected in 1..=2 {
        client.get_peers(&peer, true).await;
        assert_eq!(peer.snapshot().sequential_errors, expected);
        assert!(fixture.repository.has(peer.ip()));
    }
    client.get_peers(&peer, true).await;
    assert!(!fixture.repository.has(peer.ip()));
    assert_eq!(fixture.transport.disconnected(), [peer.ip()]);
    assert_eq!(fixture.events.all(), [Event::PeerDisconnect]);
    // Each timeout took the getPeers timeout of 5 s.
    assert_eq!(started.elapsed(), Duration::from_secs(25));
}

#[tokio::test(start_paused = true)]
async fn the_throttle_waits_until_the_limiter_lets_the_request_through() {
    let fixture = Fixture::new();
    let peer = stored(&fixture, 1);
    fixture
        .rules
        .waits
        .lock()
        .unwrap()
        .extend([Duration::from_secs(1); 2]);
    fixture
        .transport
        .answer(RouteId::GetPeers, Answer::Bytes(peers_reply(&[])));
    let started = Instant::now();
    fixture.communicator.get_peers(&peer, true).await;
    assert_eq!(
        fixture.transport.sent()[0].at - started,
        Duration::from_secs(2)
    );
    // Whether a request would wait is the limiter's answer, without consuming.
    assert!(
        !fixture
            .communicator
            .would_throttle(peer.ip(), RouteId::GetBlocks)
    );
    fixture
        .rules
        .throttled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        fixture
            .communicator
            .would_throttle(peer.ip(), RouteId::GetBlocks)
    );
}

#[tokio::test(start_paused = true)]
async fn a_post_block_reply_does_not_raise_the_peer_height_past_the_posted_block() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    // A peer with a state, from a ping.
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status_of(&block(10))));
    client
        .ping(&peer, Duration::from_secs(5), false, true, false)
        .await
        .unwrap();
    assert_eq!(peer.snapshot().height(), Some(10));
    // A reply that claims 77 for the block 11 we posted: the status the peer proved by its last
    // ping stands, and the claim is kept as a hint no higher than the block after the posted one.
    fixture.transport.answer(
        RouteId::PostBlock,
        Answer::Bytes(post_block_reply(Some(77))),
    );
    client.post_block(&peer, &block(11)).await;
    assert_eq!(peer.snapshot().height(), Some(10));
    assert_eq!(peer.snapshot().height_hint, Some(12));
    // A claim inside the bound is kept as it is; one without a height changes nothing.
    fixture.transport.answer(
        RouteId::PostBlock,
        Answer::Bytes(post_block_reply(Some(11))),
    );
    client.post_block(&peer, &block(11)).await;
    assert_eq!(peer.snapshot().height_hint, Some(11));
    fixture
        .transport
        .answer(RouteId::PostBlock, Answer::Bytes(post_block_reply(None)));
    client.post_block(&peer, &block(12)).await;
    assert_eq!(peer.snapshot().height_hint, Some(11));
    assert_eq!(peer.snapshot().height(), Some(10));
    // A peer without a state keeps none.
    let fresh = stored(&fixture, 2);
    fixture
        .transport
        .answer(RouteId::PostBlock, Answer::Bytes(post_block_reply(Some(5))));
    client.post_block(&fresh, &block(11)).await;
    assert_eq!(fresh.snapshot().state, None);
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_reply_above_the_current_milestone_is_discarded() {
    // 150 transactions a block at our height, 300 from height 1,000: the reply check allows 300.
    let chain = chain_at(10).with_milestones(milestones_with_max_transactions(1_000, 300));
    let fixture = Fixture::with(chain, options());
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let route = RouteId::GetUnconfirmedTransactions;
    fixture
        .transport
        .answer(route, Answer::Bytes(unconfirmed_reply(151)));
    fixture
        .transport
        .answer(route, Answer::Bytes(unconfirmed_reply(150)));
    fixture
        .transport
        .answer(route, Answer::Bytes(unconfirmed_reply(301)));
    assert!(
        client
            .get_unconfirmed_transactions(&peer, &[])
            .await
            .is_empty()
    );
    assert_eq!(peer.snapshot().sequential_errors, 0);
    assert_eq!(
        client.get_unconfirmed_transactions(&peer, &[]).await.len(),
        150
    );
    // Above the largest of the milestones, the reply fails its schema.
    assert!(
        client
            .get_unconfirmed_transactions(&peer, &[])
            .await
            .is_empty()
    );
    assert_eq!(peer.snapshot().sequential_errors, 1);
}

#[tokio::test(start_paused = true)]
async fn an_unconfirmed_reply_is_checked_against_the_milestone_the_chain_names_for_its_tip() {
    // 150 transactions a block at our height; the chain says the tip is under the entry of 300.
    let milestones = milestones_with_max_transactions(1_000, 300);
    let entry = milestones.all().last().unwrap().clone();
    let chain = chain_at(10)
        .with_milestones(milestones)
        .with_tip_params(entry);
    let fixture = Fixture::with(chain, options());
    let peer = stored(&fixture, 1);
    fixture.transport.answer(
        RouteId::GetUnconfirmedTransactions,
        Answer::Bytes(unconfirmed_reply(200)),
    );
    assert_eq!(
        fixture
            .communicator
            .get_unconfirmed_transactions(&peer, &[])
            .await
            .len(),
        200
    );
}

#[tokio::test(start_paused = true)]
async fn each_peer_posts_transactions_through_its_own_queue() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let (first, second) = (stored(&fixture, 1), stored(&fixture, 2));
    let accept = transactions::post_transactions_encode_response(&[]);
    for _ in 0..4 {
        let answer = Answer::After(
            Duration::from_millis(100),
            Box::new(Answer::Bytes(accept.clone())),
        );
        fixture.transport.answer(RouteId::PostTransactions, answer);
    }
    let started = Instant::now();
    for batch in 0..3_u8 {
        client.post_transactions(&first, Arc::new(vec![vec![batch]]));
    }
    client.post_transactions(&second, Arc::new(vec![vec![9]]));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let at = |ip: IpAddr| -> Vec<Duration> {
        let sent = fixture.transport.sent_on(RouteId::PostTransactions);
        sent.iter()
            .filter(|sent| sent.address.ip() == ip)
            .map(|sent| sent.at - started)
            .collect()
    };
    // Each request takes 100 ms, then the queue waits ceil(1000 / 25) = 40 ms.
    let ms = Duration::from_millis;
    assert_eq!(at(first.ip()), [ms(0), ms(140), ms(280)]);
    assert_eq!(at(second.ip()), [ms(0)]);
    let batches: Vec<ClientRequest> = fixture.rules.encoded.lock().unwrap().clone();
    let first_batches: Vec<_> = batches
        .iter()
        .filter_map(|request| match request {
            ClientRequest::PostTransactions { transactions } if transactions[0][0] < 9 => {
                Some(transactions[0][0])
            }
            _ => None,
        })
        .collect();
    assert_eq!(first_batches, [0, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn a_slow_peers_queue_holds_a_bounded_number_of_batches() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let accept = transactions::post_transactions_encode_response(&[]);
    for _ in 0..100 {
        let answer = Answer::After(
            Duration::from_secs(5),
            Box::new(Answer::Bytes(accept.clone())),
        );
        fixture.transport.answer(RouteId::PostTransactions, answer);
    }
    // The first batch is taken at once; the queue then holds at most 32 more, and the newer ones
    // are not kept.
    client.post_transactions(&peer, Arc::new(vec![vec![0]]));
    tokio::time::sleep(Duration::from_millis(10)).await;
    for batch in 1..=60_u8 {
        client.post_transactions(&peer, Arc::new(vec![vec![batch]]));
    }
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(
        fixture.transport.sent_on(RouteId::PostTransactions).len(),
        33
    );
}

#[tokio::test(start_paused = true)]
async fn a_removed_peers_queue_still_sends_what_it_holds() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let accept = transactions::post_transactions_encode_response(&[]);
    for _ in 0..3 {
        let answer = Answer::After(
            Duration::from_millis(100),
            Box::new(Answer::Bytes(accept.clone())),
        );
        fixture.transport.answer(RouteId::PostTransactions, answer);
    }
    client.post_transactions(&peer, Arc::new(vec![vec![1]]));
    client.post_transactions(&peer, Arc::new(vec![vec![2]]));
    tokio::time::sleep(Duration::from_millis(10)).await;
    client.remove_peer(peer.ip());
    assert!(!fixture.repository.has(peer.ip()));
    assert_eq!(fixture.transport.disconnected(), [peer.ip()]);
    assert_eq!(fixture.events.all(), [Event::PeerDisconnect]);
    // A new batch after the removal goes through a new queue, in parallel with the old one.
    client.post_transactions(&peer, Arc::new(vec![vec![3]]));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        fixture.transport.sent_on(RouteId::PostTransactions).len(),
        3
    );
}

// ---- ping -----------------------------------------------------------------------------------

/// The attestation object of validator `index` for `round`, signed by its first consensus key.
fn attestation(index: u8, round: u32) -> Vec<u8> {
    attestation_signed_by(index, round, seed(index, 0))
}

/// The attestation object of validator `index` for `round`, signed with the key of `seed`.
fn attestation_signed_by(index: u8, round: u32, seed: [u8; 32]) -> Vec<u8> {
    attestation_support::attest(&identity(), address(index), round, "4.3.1", seed)
}

/// The round the node's tip is in (the chain of ten blocks, five seats).
const ROUND: u32 = 2;

#[tokio::test(start_paused = true)]
async fn a_ping_verifies_the_peer_and_records_its_state() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let tip = fixture.chain.last_block();
    let objects = vec![attestation(1, ROUND), attestation(2, ROUND)];
    fixture.transport.answer(
        RouteId::GetStatus,
        Answer::Bytes(status_reply(&tip, objects)),
    );
    let state = client
        .ping(&peer, Duration::from_secs(60), true, false, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.height(), 10);
    assert_eq!(state.id, tip.id);
    let pinged = peer.snapshot();
    assert_eq!(pinged.state, Some(state.clone()));
    assert_eq!(pinged.last_pinged, Some(START_MS));
    assert!(!pinged.stale);
    assert_eq!(pinged.version.as_deref(), Some("4.3.1"));
    // The two validators who attested are the peer's, and the online record has their versions.
    assert_eq!(pinged.validators, [address(1), address(2)]);
    let online = fixture.online.0.lock().unwrap().clone();
    assert_eq!(
        online,
        [
            (address(1), ROUND, "4.3.1".to_owned()),
            (address(2), ROUND, "4.3.1".to_owned())
        ]
    );
    // The verifier got the claimed state and a deadline 60 s away; getStatus took 5 s at most.
    assert_eq!(fixture.verifier.claimed.lock().unwrap()[0], state);
    assert_eq!(fixture.transport.sent()[0].timeout, Duration::from_secs(5));
    let deadline = fixture.verifier.deadlines.lock().unwrap()[0];
    assert_eq!(deadline.remaining().unwrap(), Duration::from_secs(60));
}

#[tokio::test(start_paused = true)]
async fn a_ping_skips_ignored_and_recently_pinged_peers() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let status = status_of(&block(10));
    let ignored = stored(&fixture, 1);
    ignored.with(|peer| (1..=3).for_each(|i| peer.add_infraction(START_MS - i)));
    let ping = |peer, force| client.ping(peer, Duration::from_secs(5), false, force, false);
    assert_eq!(ping(&ignored, true).await, Ok(None));
    // The version defaults to our own before anything else.
    assert_eq!(ignored.snapshot().version.as_deref(), Some("4.3.1"));

    let recent = stored(&fixture, 2);
    recent.with(|peer| {
        peer.stale = false;
        peer.last_pinged = Some(START_MS - 60_000);
    });
    assert_eq!(ping(&recent, false).await, Ok(None));
    assert!(fixture.transport.sent().is_empty());
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status.clone()));
    assert!(ping(&recent, true).await.unwrap().is_some());
    // A stale peer is pinged however recently it was.
    recent.with(|peer| peer.stale = true);
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status));
    assert!(ping(&recent, false).await.unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn a_step_of_the_wall_clock_moves_the_last_ping_neither_way() {
    for step in [3_600_000, -3_600_000] {
        let fixture = Fixture::new();
        let client = &fixture.communicator;
        let status = || Answer::Bytes(status_of(&block(10)));
        let peer = stored(&fixture, 1);
        let ping = |force| client.ping(&peer, Duration::from_secs(5), false, force, false);
        fixture.transport.answer(RouteId::GetStatus, status());
        assert!(ping(true).await.unwrap().is_some());
        fixture.clock.step(step);
        // Pinged a moment ago: not asked again before two minutes have passed.
        fixture.transport.answer(RouteId::GetStatus, status());
        assert_eq!(ping(false).await, Ok(None), "{step}");
        fixture.clock.advance(120_000);
        assert!(ping(false).await.unwrap().is_some(), "{step}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_ping_fails_as_the_client_names_it() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let transport = &fixture.transport;
    let ping = |timeout| client.ping(&peer, timeout, false, true, false);
    let five = Duration::from_secs(5);
    // No reply.
    assert_eq!(ping(five).await, Err(PingError::StatusResponse(peer.ip())));
    // The deadline passed while getStatus was answered.
    let status = status_of(&block(10));
    let slow = Answer::After(
        Duration::from_secs(3),
        Box::new(Answer::Bytes(status.clone())),
    );
    transport.answer(RouteId::GetStatus, slow);
    assert_eq!(
        ping(Duration::from_secs(3)).await,
        Err(PingError::PingTimeout { timeout_ms: 3_000 })
    );
    assert_eq!(
        transport.sent().last().unwrap().timeout,
        Duration::from_secs(3)
    );
    // The deadline passed during the verification.
    *fixture.verifier.full.lock().unwrap() = Err(VerificationStopped::Deadline);
    transport.answer(RouteId::GetStatus, Answer::Bytes(status.clone()));
    let stopped = PingError::Stopped(VerificationStopped::Deadline);
    assert_eq!(ping(five).await, Err(stopped));
    // The chain did not verify.
    *fixture.verifier.full.lock().unwrap() = Ok(None);
    transport.answer(RouteId::GetStatus, Answer::Bytes(status));
    assert_eq!(ping(five).await, Err(PingError::VerificationFailed));
    assert_eq!(peer.snapshot().verification, None);
    // None of these set a state.
    assert_eq!(peer.snapshot().state, None);
    assert!(peer.snapshot().stale);
}

#[tokio::test(start_paused = true)]
async fn a_fast_ping_still_needs_a_full_verification_on_record() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let status = status_of(&block(10));
    let fast = |peer| client.ping(peer, Duration::from_millis(2_500), false, true, true);
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status.clone()));
    // Never verified in full: the full result is checked and refuses it.
    assert_eq!(fast(&peer).await, Err(PingError::VerificationFailed));
    assert!(peer.snapshot().fast_verification.is_some());
    let verified = Verification {
        my_height: 10,
        their_height: 10,
        highest_common_height: 10,
    };
    peer.with(|peer| peer.verification = Some(verified));
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status.clone()));
    assert!(fast(&peer).await.unwrap().is_some());
    assert_eq!(
        fixture.transport.sent()[1].timeout,
        Duration::from_millis(2_500)
    );
    // The node could not read its chain: the ping fails, and the last result stays.
    let last = peer.snapshot().fast_verification;
    assert!(last.is_some());
    *fixture.verifier.fast.lock().unwrap() = Err(VerificationStopped::Lookup);
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status.clone()));
    let stopped = PingError::Stopped(VerificationStopped::Lookup);
    assert_eq!(fast(&peer).await, Err(stopped));
    assert_eq!(peer.snapshot().fast_verification, last);
    *fixture.verifier.fast.lock().unwrap() = Ok(None);
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status));
    assert_eq!(fast(&peer).await, Err(PingError::VerificationFailed));
    assert_eq!(peer.snapshot().fast_verification, None);
}

#[tokio::test(start_paused = true)]
async fn a_fast_ping_does_not_raise_the_tip_above_what_a_full_ping_verified() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status_of(&block(10))));
    client
        .ping(&peer, Duration::from_secs(5), false, true, false)
        .await
        .unwrap();
    assert_eq!(peer.snapshot().height(), Some(10));
    let fast = |peer| client.ping(peer, Duration::from_millis(2_500), false, true, true);
    let answer = |height: u32, ours: u32, common: Option<u32>| {
        fixture
            .transport
            .answer(RouteId::GetStatus, Answer::Bytes(status_of(&block(height))));
        *fixture.verifier.fast.lock().unwrap() = Ok(Some(FastVerification {
            my_height: ours,
            their_height: height,
            highest_common_height: common,
        }));
    };
    // A well-formed header of height 30 above both our tip (10) and what the full ping verified
    // (10): kept as a hint, the tip stays, and the peer is marked for a full verification.
    answer(30, 10, None);
    assert!(fast(&peer).await.is_ok());
    let held = peer.snapshot();
    assert_eq!((held.height(), held.height_hint), (Some(10), Some(30)));
    assert!(held.stale, "marked for a full verification");
    // A header that is our own block, or one at or under what the full ping verified, is the
    // peer's tip as before, and the hint is gone.
    answer(10, 10, Some(10));
    assert!(fast(&peer).await.is_ok());
    let held = peer.snapshot();
    assert_eq!((held.height(), held.height_hint), (Some(10), None));
    assert!(!held.stale);
    peer.with(|peer| {
        peer.verification = Some(Verification {
            my_height: 10,
            their_height: 15,
            highest_common_height: 10,
        });
    });
    answer(14, 10, None);
    assert!(fast(&peer).await.is_ok());
    assert_eq!(peer.snapshot().height(), Some(14));
    answer(16, 10, None);
    assert!(fast(&peer).await.is_ok());
    let held = peer.snapshot();
    assert_eq!((held.height(), held.height_hint), (Some(14), Some(16)));
    // A header at or below our tip that is not our block is still taken: the node finds the fork.
    answer(9, 10, None);
    assert!(fast(&peer).await.is_ok());
    assert_eq!(peer.snapshot().height(), Some(9));
}

#[tokio::test(start_paused = true)]
async fn only_attestations_the_chain_expects_count() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let tip = fixture.chain.last_block();
    let ping = |peer| client.ping(peer, Duration::from_secs(5), true, true, false);
    // A valid signature by a key the chain does not hold for validator 1, an attestation of a
    // round outside the window, and one by a validator who is not seated: none counts, and the
    // valid one after them still does.
    let first = stored(&fixture, 1);
    let objects = vec![
        attestation_signed_by(1, ROUND, seed(9, 3)),
        attestation(2, ROUND + 5),
        attestation(7, ROUND),
        attestation(3, ROUND),
    ];
    fixture.transport.answer(
        RouteId::GetStatus,
        Answer::Bytes(status_reply(&tip, objects)),
    );
    ping(&first).await.unwrap();
    assert_eq!(first.snapshot().validators, [address(3)]);
    assert_eq!(
        fixture.online.0.lock().unwrap().clone(),
        [(address(3), ROUND, "4.3.1".to_owned())]
    );
    // The attestation of the round before still counts while the key is the same.
    let second = stored(&fixture, 2);
    let objects = vec![attestation(4, ROUND - 1)];
    fixture.transport.answer(
        RouteId::GetStatus,
        Answer::Bytes(status_reply(&tip, objects)),
    );
    ping(&second).await.unwrap();
    assert_eq!(second.snapshot().validators, [address(4)]);
}

#[tokio::test(start_paused = true)]
async fn an_attestation_is_recorded_online_once_however_many_peers_present_it() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let tip = fixture.chain.last_block();
    let object = attestation(1, ROUND);
    let peers = [stored(&fixture, 1), stored(&fixture, 2)];
    for peer in &peers {
        fixture.transport.answer(
            RouteId::GetStatus,
            Answer::Bytes(status_reply(&tip, vec![object.clone()])),
        );
        client
            .ping(peer, Duration::from_secs(5), true, true, false)
            .await
            .unwrap();
    }
    // Both peers carry the validator; the online record has the first presentation only.
    for peer in &peers {
        assert_eq!(peer.snapshot().validators, [address(1)]);
    }
    assert_eq!(fixture.online.0.lock().unwrap().len(), 1);
    // A ping that does not attest changes nothing.
    let third = stored(&fixture, 3);
    fixture.transport.answer(
        RouteId::GetStatus,
        Answer::Bytes(status_reply(&tip, vec![attestation(2, ROUND)])),
    );
    client
        .ping(&third, Duration::from_secs(5), false, true, false)
        .await
        .unwrap();
    assert!(third.snapshot().validators.is_empty());
    assert_eq!(fixture.online.0.lock().unwrap().len(), 1);
}

// ---- the verifier's requests ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn the_verifier_asks_for_common_blocks_and_blocks_after_a_height() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let null = peer_codecs::get_common_blocks_encode_response(&GetCommonBlocksResponse::default());
    fixture
        .transport
        .answer(RouteId::GetCommonBlocks, Answer::Bytes(null));
    assert_eq!(
        VerifierLink::common_blocks(client, &peer, &ids(9), Duration::from_millis(1_234)).await,
        None
    );
    let reply = blocks_reply(&[listed(&block(4)), listed(&block(5))]);
    fixture
        .transport
        .answer(RouteId::GetBlocks, Answer::Bytes(reply));
    let fetched: Vec<DownloadedBlock> = client
        .blocks_after(&peer, 3, 2, Duration::from_secs(30))
        .await;
    assert_eq!(fetched.len(), 2);
    assert_eq!(fetched[0].height(), 4);
    let sent = fixture.transport.sent();
    // The reply is received up to what two blocks of the largest size fill, not the message limit.
    let block = limits::max_block_bytes(
        limits::DEFAULT_MAX_PAYLOAD,
        limits::DEFAULT_MAX_TRANSACTIONS,
    );
    let two_blocks = 2 * (usize::try_from(block).unwrap() + 4) + limits::BLOCK_REPLY_MARGIN;
    assert!(two_blocks < LARGE);
    assert_eq!(
        (sent[0].timeout, sent[0].limit),
        (Duration::from_millis(1_234), SMALL)
    );
    assert_eq!(
        (sent[1].timeout, sent[1].limit),
        (Duration::from_secs(30), two_blocks)
    );
    // No valid reply: no blocks.
    assert!(
        client
            .blocks_after(&peer, 3, 2, Duration::from_secs(30))
            .await
            .is_empty()
    );
}

// ---- downloaded blocks --------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn an_idle_download_pauses_a_millisecond_after_each_block() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    fixture.chain.set_idle(true);
    let reply = blocks_reply(&[listed(&block(6)), listed(&block(7))]);
    fixture
        .transport
        .answer(RouteId::GetBlocks, Answer::Bytes(reply));
    let started = Instant::now();
    let downloaded = client
        .get_peer_blocks(&peer, BlocksRequest::after(5))
        .await
        .unwrap();
    assert_eq!(started.elapsed(), Duration::from_millis(2));
    assert_eq!(downloaded.len(), 2);
    assert_eq!(downloaded[1].block, block(7));
}

#[tokio::test(start_paused = true)]
async fn a_block_with_more_transactions_than_any_milestone_allows_fails_the_download() {
    let fixture = Fixture::new();
    let client = &fixture.communicator;
    let peer = stored(&fixture, 1);
    let reference = block(5);
    let filler = vec![vec![7_u8; 40]; 151];
    let body_block = |count: usize| {
        block_with_body(
            &identity(),
            6,
            *reference.id.as_bytes(),
            producer_of(6),
            seed(producer_of(6), 0),
            0,
            &filler[..count],
        )
    };
    // The devnet's blocks hold at most 150 transactions.
    fixture.transport.answer(
        RouteId::GetBlocks,
        Answer::Bytes(blocks_reply(&[listed(&body_block(151))])),
    );
    let failed = client.get_peer_blocks(&peer, BlocksRequest::after(5)).await;
    assert_eq!(
        failed,
        Err(DownloadError::TooManyTransactions {
            height: 6,
            count: 151,
            most: 150
        })
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
    // As many as a milestone allows are read.
    let peer = stored(&fixture, 2);
    fixture.transport.answer(
        RouteId::GetBlocks,
        Answer::Bytes(blocks_reply(&[listed(&body_block(150))])),
    );
    let downloaded = client.get_peer_blocks(&peer, BlocksRequest::after(5)).await;
    assert_eq!(downloaded.map(|blocks| blocks.len()), Ok(1));
    assert!(peer.snapshot().violations.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_reply_with_more_blocks_than_asked_fails_the_download() {
    let fixture = Fixture::new();
    let peer = stored(&fixture, 1);
    let reply = blocks_reply(&[listed(&block(6)), listed(&block(7)), listed(&block(8))]);
    fixture
        .transport
        .answer(RouteId::GetBlocks, Answer::Bytes(reply));
    let request = BlocksRequest {
        block_limit: 2,
        ..BlocksRequest::after(5)
    };
    let failed = fixture.communicator.get_peer_blocks(&peer, request).await;
    assert_eq!(
        failed,
        Err(DownloadError::TooManyBlocks { asked: 2, got: 3 })
    );
    assert_eq!(peer.snapshot().violations.len(), 1);
}

// ---- integration: the real peer rules ----------------------------------------------------------

/// The communicator over the scripted transport with the real peer rules.
fn with_real_rules(chain: Chain) -> Fixture<Transport, heartwood_p2p::utils::rules::Rules> {
    let rules = heartwood_p2p::utils::rules::Rules::new(100, 25);
    Fixture::over(Transport::default(), rules, chain, options())
}

/// The headers every request carries: our version and port.
fn our_headers() -> Option<heartwood_p2p_wire::messages::shared::Headers> {
    Some(heartwood_p2p_wire::messages::shared::Headers {
        version: Some("4.3.1".to_owned()),
        port: Some(4002),
        ..Default::default()
    })
}

#[tokio::test(start_paused = true)]
async fn each_route_writes_its_request_with_our_headers() {
    let fixture = with_real_rules(chain_at(10));
    let client = &fixture.communicator;
    let peer = peer(1);
    fixture.repository.set(peer.clone());
    fixture
        .transport
        .answer(RouteId::GetStatus, Answer::Bytes(status_of(&block(10))));
    client
        .ping(&peer, Duration::from_secs(5), false, true, false)
        .await
        .ok();
    client.get_peers(&peer, true).await;
    client
        .has_common_blocks(&peer, &ids(2), Duration::from_secs(1))
        .await;
    client
        .get_peer_blocks(&peer, BlocksRequest::after(5))
        .await
        .ok();
    client.get_unconfirmed_transactions(&peer, &[]).await;
    client.post_block(&peer, &block(11)).await;
    client.post_transactions(&peer, Arc::new(vec![vec![1, 2]]));
    tokio::time::sleep(Duration::from_secs(30)).await;

    let payload = |route| fixture.transport.sent_on(route)[0].payload.clone();
    let status = peer_codecs::get_status_decode_request(&payload(RouteId::GetStatus)).unwrap();
    assert_eq!(status.headers, our_headers());
    let peers = peer_codecs::get_peers_decode_request(&payload(RouteId::GetPeers)).unwrap();
    assert_eq!(peers.headers, our_headers());
    let common =
        peer_codecs::get_common_blocks_decode_request(&payload(RouteId::GetCommonBlocks)).unwrap();
    let expected_ids: Vec<String> = ids(2)
        .iter()
        .map(|id| heartwood_primitives::hex::encode(id.as_bytes()))
        .collect();
    assert_eq!((common.ids, common.headers), (expected_ids, our_headers()));
    let sent = fixture.transport.sent_on(RouteId::GetBlocks);
    let full = blocks::get_blocks_decode_request(&sent[0].payload).unwrap();
    assert_eq!(
        (full.last_block_height, full.block_limit),
        (Some(5), Some(400))
    );
    assert_eq!(full.headers, our_headers());
    let route = RouteId::GetUnconfirmedTransactions;
    let pool = transactions::get_unconfirmed_transactions_decode_request(&payload(route)).unwrap();
    assert_eq!(pool.request.count_only, None);
    assert!(pool.exclude.is_empty());
    assert_eq!(pool.request.headers, our_headers());
    let posted = blocks::post_block_decode_request(&payload(RouteId::PostBlock)).unwrap();
    assert_eq!(posted.block, Some(block(11).bytes));
    let route = RouteId::PostTransactions;
    let batch = transactions::post_transactions_decode_request(&payload(route)).unwrap();
    assert_eq!(batch.transactions, [vec![1, 2]]);
    assert_eq!(batch.message.headers, our_headers());
}

#[tokio::test(start_paused = true)]
async fn the_real_limiter_spaces_requests_to_one_peer() {
    let fixture = with_real_rules(chain_at(10));
    let client = &fixture.communicator;
    let (first, second) = (peer(1), peer(2));
    let started = Instant::now();
    // getPeers: 1 a second; getBlocks: 1 in 2 s; another peer has limits of its own.
    for _ in 0..2 {
        fixture
            .transport
            .answer(RouteId::GetPeers, Answer::Bytes(peers_reply(&[])));
    }
    client.get_peers(&first, true).await;
    client.get_peers(&first, true).await;
    for _ in 0..3 {
        fixture
            .transport
            .answer(RouteId::GetBlocks, Answer::Bytes(blocks_reply(&[])));
    }
    client
        .get_peer_blocks(&first, BlocksRequest::after(1))
        .await
        .unwrap();
    client
        .get_peer_blocks(&first, BlocksRequest::after(1))
        .await
        .unwrap();
    client
        .get_peer_blocks(&second, BlocksRequest::after(1))
        .await
        .unwrap();
    let at: Vec<Duration> = fixture
        .transport
        .sent()
        .iter()
        .map(|sent| sent.at - started)
        .collect();
    let seconds = Duration::from_secs;
    assert_eq!(
        at,
        [seconds(0), seconds(1), seconds(1), seconds(3), seconds(3)]
    );
    assert!(client.would_throttle(first.ip(), RouteId::GetBlocks));
    assert!(!client.would_throttle(first.ip(), RouteId::GetStatus));
}

#[tokio::test(start_paused = true)]
async fn the_real_reply_check_discards_an_oversize_unconfirmed_reply() {
    let fixture =
        with_real_rules(chain_at(10).with_milestones(milestones_with_max_transactions(1_000, 300)));
    let client = &fixture.communicator;
    let peer = peer(1);
    fixture.repository.set(peer.clone());
    let route = RouteId::GetUnconfirmedTransactions;
    for count in [151, 150, 301] {
        fixture
            .transport
            .answer(route, Answer::Bytes(unconfirmed_reply(count)));
    }
    assert!(
        client
            .get_unconfirmed_transactions(&peer, &[])
            .await
            .is_empty()
    );
    assert_eq!(peer.snapshot().sequential_errors, 0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        client.get_unconfirmed_transactions(&peer, &[]).await.len(),
        150
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        client
            .get_unconfirmed_transactions(&peer, &[])
            .await
            .is_empty()
    );
    assert_eq!(peer.snapshot().sequential_errors, 1);
    assert_eq!(peer.snapshot().violations.len(), 1);
}
