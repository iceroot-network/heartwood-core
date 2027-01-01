//! The server's controllers over a node that stores a chain of ID blocks: what each public route
//! answers, the limits of `docs/spec/wire.md` on both sides of the line, the scoring of the
//! failures a post brings, and two sessions over real TLS (the peer list the client reads, the
//! pacing of getBlocks).
//!
//! Every block is built with the production encoders and carries a real signature by the key of
//! its producer; every request is one the client sends, or a well-formed request over a limit.
//! No frame, handshake, block or signature is cut or altered; the cases that need one are not
//! written here, except one: a block's second copy, which differs from the first in its last byte,
//! to see that a copy with another body is not answered as a ping.

#![cfg(all(feature = "node", feature = "difftest"))]

mod chain_support;
mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use chain_support::served_node::{
    ListedPeers, ServedNode, controllers, node_identity, serve_with_peers,
};
use chain_support::*;
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::hidden::{HiddenEntry, HiddenPeers};
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::node_services::PeerSide;
use heartwood_p2p::peer::Peer;
use heartwood_p2p::scoring::{ScoreRules, Scoring};
use heartwood_p2p::server::controllers::Controllers;
use heartwood_p2p::server::seams::{RouteHandlers, ServerRefusal, ServerRequest, SessionId};
use heartwood_p2p::tls::{self, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::get_blocks_decode_response;
use heartwood_p2p_wire::codecs::peer::get_peers_decode_response;
use heartwood_p2p_wire::codecs::transactions::{
    PostTransactionsInput, UnconfirmedRequestInput, get_unconfirmed_transactions_decode_response,
    get_unconfirmed_transactions_encode_request, post_transactions_decode_response,
    post_transactions_encode_request,
};
use heartwood_p2p_wire::limits::{self, BlockParams};
use heartwood_p2p_wire::messages::Proto;
use heartwood_p2p_wire::messages::blocks::{GetBlocksRequest, PostBlockResponse};
use heartwood_p2p_wire::messages::peer::{GetCommonBlocksRequest, GetCommonBlocksResponse};
use heartwood_p2p_wire::messages::shared::Headers as WireHeaders;
use heartwood_p2p_wire::replies::{check_peer_entries, check_unconfirmed};
use heartwood_p2p_wire::requests::{BlockLimit, ClientRequest, CommonBlockIds, Headers};
use heartwood_primitives::hex;
use server_support::{START_MS, VERSION, options as server_options, peer as local_peer};

/// Where the caller of a direct request lives.
fn caller() -> IpAddr {
    IpAddr::from([192, 0, 2, 7])
}

/// The node's own forger.
fn forger() -> IpAddr {
    server_support::FORGER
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

/// A node that stores `blocks`, its peer side and its controllers.
struct Bench {
    node: Arc<ServedNode>,
    peers: Arc<ListedPeers>,
    scoring: Arc<Scoring>,
    controllers: Controllers,
}

fn bench_with(blocks: Vec<Arc<ChainBlock>>, rules: ScoreRules, hidden: HiddenPeers) -> Bench {
    bench_of(ServedNode::new(blocks), rules, hidden)
}

fn bench_of(node: ServedNode, rules: ScoreRules, hidden: HiddenPeers) -> Bench {
    // A posted block of another branch is a claim only when its signature verifies.
    heartwood_primitives::mldsa::assume_self_test_passed();
    let node = Arc::new(node);
    let peers = Arc::new(ListedPeers::default());
    let scoring = Arc::new(Scoring::new(rules));
    let controllers = controllers(
        &node,
        Arc::clone(&peers) as Arc<dyn PeerSide>,
        Arc::clone(&scoring),
        hidden,
    );
    Bench {
        node,
        peers,
        scoring,
        controllers,
    }
}

fn bench(blocks: Vec<Arc<ChainBlock>>) -> Bench {
    bench_with(blocks, ScoreRules::default(), HiddenPeers::new([]))
}

impl Bench {
    async fn ask_as(
        &self,
        route: RouteId,
        payload: Vec<u8>,
        ip: IpAddr,
        node_id: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, ServerRefusal> {
        let request = ServerRequest {
            payload,
            ip,
            session: SessionId(1),
            from_forger: ip == forger(),
            node_id,
        };
        self.controllers.handle(route, request).await
    }

    async fn ask(&self, route: RouteId, payload: Vec<u8>) -> Result<Vec<u8>, ServerRefusal> {
        self.ask_as(route, payload, caller(), None).await
    }
}

fn is_validation_failure(refusal: &ServerRefusal) -> bool {
    (refusal.status, refusal.message.as_str()) == (400, "Validation failed")
}

// ---- getPeers --------------------------------------------------------------------------------

fn id_of(n: u32) -> [u8; 32] {
    let mut id = [0xa5; 32];
    id[..4].copy_from_slice(&n.to_be_bytes());
    id
}

fn peer_at(n: u32, latency: u32) -> Peer {
    let mut peer = Peer::new(IpAddr::from((0x0a00_0000 + n).to_be_bytes()), 4002);
    peer.latency = Some(latency);
    peer
}

fn get_peers_request() -> Vec<u8> {
    ClientRequest::GetPeers.encode(&headers())
}

#[tokio::test]
async fn get_peers_names_the_fastest_two_thousand_with_the_ids_their_handshakes_proved() {
    let bench = bench(chain(3, 0));
    for n in 0..2_005_u32 {
        bench.peers.know(peer_at(n, 5_000 - n), Some(id_of(n)));
    }
    let answer = bench
        .ask(RouteId::GetPeers, get_peers_request())
        .await
        .unwrap();
    let listed = get_peers_decode_response(&answer).unwrap();
    assert_eq!(listed.len(), limits::MAX_PEERS);
    // The reader of the reply (the client's rules) takes every entry with its id.
    let entries = check_peer_entries(&listed).expect("every entry carries a valid id");
    assert_eq!(entries.len(), 2_000);
    // The lowest latency first: n = 2004 has 2996 ms.
    assert_eq!(entries[0].address.ip, "10.0.7.212");
    assert_eq!(entries[0].node_id, id_of(2_004));
    assert_eq!(entries[0].address.port, 4002);
}

#[tokio::test]
async fn get_peers_leaves_out_what_it_cannot_name_with_an_id_the_caller_and_the_hidden() {
    let hidden =
        HiddenPeers::new(["10.1.0.0/16", "10.2.0.5"].map(|text| HiddenEntry::parse(text).unwrap()));
    let bench = bench_with(chain(3, 0), ScoreRules::default(), hidden);
    let at = |ip: [u8; 4]| Peer::new(IpAddr::from(ip), 4002);
    // Listed: the first two. Left out, in order: no proven id; the caller's address; an address
    // the caller's node id also reaches; two hidden by address.
    bench.peers.know(at([10, 3, 0, 1]), Some(id_of(1)));
    bench.peers.know(at([10, 3, 0, 2]), Some(id_of(2)));
    bench.peers.know(at([10, 3, 0, 3]), None);
    bench.peers.know(at([192, 0, 2, 7]), Some(id_of(7)));
    bench.peers.know(at([10, 3, 0, 4]), Some(id_of(8)));
    bench.peers.know(at([10, 1, 0, 9]), Some(id_of(9)));
    bench.peers.know(at([10, 2, 0, 5]), Some(id_of(10)));
    let answer = bench
        .ask_as(
            RouteId::GetPeers,
            get_peers_request(),
            caller(),
            Some(id_of(8)),
        )
        .await
        .unwrap();
    let listed = get_peers_decode_response(&answer).unwrap();
    let mut named: Vec<String> = listed.iter().filter_map(|peer| peer.ip.clone()).collect();
    named.sort();
    assert_eq!(named, ["10.3.0.1", "10.3.0.2"]);
    assert!(check_peer_entries(&listed).is_ok());
}

/// The node ids that handshakes proved, by address: what getPeers lists and what a hidden node
/// id is read from are the one record.
struct ProvenAt(Vec<(IpAddr, [u8; 32])>);

impl heartwood_p2p::seams::VerifiedKeys for ProvenAt {
    fn verified_key(&self, ip: IpAddr) -> Option<heartwood_p2p::seams::VerifiedKey> {
        let (_, id) = self.0.iter().find(|(at, _)| *at == ip)?;
        Some(heartwood_p2p::seams::VerifiedKey {
            node_id: hex::encode(id),
            pinned: false,
        })
    }
}

#[tokio::test]
async fn a_sentry_never_lists_its_private_relay_named_by_node_id() {
    // The relay is named by its node id; it is known by the id its handshake proved, at an
    // address no entry names. A normal peer is listed.
    let relay_id = hex::encode(&id_of(5));
    let hidden = HiddenPeers::new([HiddenEntry::parse(&relay_id).unwrap()]).with_keys(Arc::new(
        ProvenAt(vec![(IpAddr::from([10, 9, 9, 9]), id_of(5))]),
    ));
    let bench = bench_with(chain(3, 0), ScoreRules::default(), hidden);
    let at = |ip: [u8; 4]| Peer::new(IpAddr::from(ip), 4002);
    bench.peers.know(at([10, 3, 0, 1]), Some(id_of(1)));
    bench.peers.know(at([10, 9, 9, 9]), Some(id_of(5)));
    let answer = bench
        .ask_as(RouteId::GetPeers, get_peers_request(), caller(), None)
        .await
        .unwrap();
    let listed = get_peers_decode_response(&answer).unwrap();
    let named: Vec<String> = listed.iter().filter_map(|peer| peer.ip.clone()).collect();
    assert_eq!(named, ["10.3.0.1"]);
}

#[tokio::test]
async fn a_sentry_never_lists_its_private_relay_named_by_address() {
    let hidden = HiddenPeers::new([HiddenEntry::parse("10.9.9.9").unwrap()]);
    let bench = bench_with(chain(3, 0), ScoreRules::default(), hidden);
    let at = |ip: [u8; 4]| Peer::new(IpAddr::from(ip), 4002);
    bench.peers.know(at([10, 3, 0, 1]), Some(id_of(1)));
    bench.peers.know(at([10, 9, 9, 9]), Some(id_of(5)));
    let answer = bench
        .ask_as(RouteId::GetPeers, get_peers_request(), caller(), None)
        .await
        .unwrap();
    let listed = get_peers_decode_response(&answer).unwrap();
    let named: Vec<String> = listed.iter().filter_map(|peer| peer.ip.clone()).collect();
    assert_eq!(named, ["10.3.0.1"]);
}

#[tokio::test]
async fn a_node_that_has_proven_no_id_names_no_peer() {
    let bench = bench(chain(3, 0));
    bench.peers.know(peer_at(1, 10), None);
    bench.peers.know(peer_at(2, 20), None);
    let answer = bench
        .ask(RouteId::GetPeers, get_peers_request())
        .await
        .unwrap();
    assert!(get_peers_decode_response(&answer).unwrap().is_empty());
}

// ---- getCommonBlocks -------------------------------------------------------------------------

fn common_request(ids: Vec<String>) -> Vec<u8> {
    GetCommonBlocksRequest {
        ids,
        headers: wire_headers(),
        ..GetCommonBlocksRequest::default()
    }
    .encode()
}

fn common_height(answer: &[u8]) -> Option<(u32, String)> {
    let reply = GetCommonBlocksResponse::decode(answer).unwrap();
    reply.common.map(|c| (c.height.unwrap(), c.id.unwrap()))
}

#[tokio::test]
async fn get_common_blocks_answers_the_highest_block_among_one_to_ten_ids() {
    let blocks = chain(12, 0);
    let bench = bench(blocks.clone());
    let id = |height: usize| hex::encode(blocks[height - 1].id.as_bytes());
    let unknown = hex::encode(&[0xee; 32]);

    let ids = vec![id(3), unknown.clone(), id(9), id(5)];
    let answer = bench
        .ask(RouteId::GetCommonBlocks, common_request(ids))
        .await
        .unwrap();
    assert_eq!(common_height(&answer), Some((9, id(9))));

    // None of the ids is a block of the node: no common block.
    let answer = bench
        .ask(RouteId::GetCommonBlocks, common_request(vec![unknown]))
        .await
        .unwrap();
    assert_eq!(common_height(&answer), None);

    // The ids are matched as text: an id in capitals names no block.
    let answer = bench
        .ask(
            RouteId::GetCommonBlocks,
            common_request(vec![id(7).to_ascii_uppercase()]),
        )
        .await
        .unwrap();
    assert_eq!(common_height(&answer), None);

    // The ids are named as a client names them.
    let ids = CommonBlockIds::new(vec![blocks[10].id]).unwrap();
    let request = ClientRequest::GetCommonBlocks { ids }.encode(&headers());
    let answer = bench.ask(RouteId::GetCommonBlocks, request).await.unwrap();
    assert_eq!(common_height(&answer), Some((11, id(11))));
}

#[tokio::test]
async fn get_common_blocks_takes_ten_ids_and_refuses_eleven_or_none() {
    let blocks = chain(12, 0);
    let bench = bench(blocks.clone());
    let ids = |count: usize| -> Vec<String> {
        (0..count)
            .map(|n| hex::encode(blocks[n].id.as_bytes()))
            .collect()
    };
    let answer = bench
        .ask(RouteId::GetCommonBlocks, common_request(ids(10)))
        .await
        .unwrap();
    assert_eq!(common_height(&answer).map(|(height, _)| height), Some(10));
    for count in [11, 0] {
        let refused = bench
            .ask(RouteId::GetCommonBlocks, common_request(ids(count)))
            .await
            .expect_err("a count outside 1 to 10 is refused");
        assert!(is_validation_failure(&refused), "{refused:?}");
    }
}

// ---- getBlocks -------------------------------------------------------------------------------

fn blocks_request(after: u32, limit: Option<u32>) -> Vec<u8> {
    GetBlocksRequest {
        last_block_height: Some(after),
        block_limit: limit,
        serialised: Some(true),
        headers: wire_headers(),
        ..GetBlocksRequest::default()
    }
    .encode()
}

fn heights(answer: &[u8]) -> Vec<u32> {
    let listed = get_blocks_decode_response(answer).unwrap();
    (listed.iter())
        .map(|listed| ChainBlock::decode(&listed.block).unwrap().height())
        .collect()
}

#[tokio::test]
async fn get_blocks_lists_from_the_height_after_the_one_asked_up_to_the_count_or_the_tip() {
    let bench = bench(chain(12, 0));
    let ask = |after: u32, limit: Option<u32>| {
        bench.ask(RouteId::GetBlocks, blocks_request(after, limit))
    };

    assert_eq!(heights(&ask(5, Some(3)).await.unwrap()), [6, 7, 8]);
    // No limit: as many as the tip allows, up to 400.
    assert_eq!(
        heights(&ask(5, None).await.unwrap()),
        [6, 7, 8, 9, 10, 11, 12]
    );
    // A concurrent commit can put a newer block in the store. Bound the read itself.
    assert_eq!(bench.node.store_asks().last().copied(), Some((6, 7)));
    // The last block of the chain, and beyond it: nothing.
    assert!(heights(&ask(12, Some(10)).await.unwrap()).is_empty());
    assert!(heights(&ask(40, Some(10)).await.unwrap()).is_empty());
    assert!(heights(&ask(u32::MAX, Some(10)).await.unwrap()).is_empty());
}

#[tokio::test]
async fn get_blocks_never_sends_the_genesis_block_and_never_reads_more_than_four_hundred() {
    let bench = bench(chain(402, 0));
    // Height 0 and height 1 both start at the block after the genesis block.
    for after in [0, 1] {
        let answer = bench
            .ask(RouteId::GetBlocks, blocks_request(after, Some(3)))
            .await
            .unwrap();
        assert_eq!(heights(&answer), [2, 3, 4]);
    }
    // A well-formed request for more than the wire allows asks the store for 400.
    bench
        .ask(RouteId::GetBlocks, blocks_request(1, Some(100_000)))
        .await
        .unwrap();
    let asks = bench.node.store_asks();
    assert_eq!(asks.last().copied(), Some((2, 400)));
    assert!(asks.iter().all(|(_, limit)| *limit <= 400), "{asks:?}");
    assert_eq!(
        u32::try_from(limits::MAX_BLOCKS).unwrap(),
        heartwood_p2p::server::controllers::blocks::DEFAULT_BLOCK_LIMIT
    );
}

// ---- postBlock -------------------------------------------------------------------------------

/// The block after the tip of `blocks`, produced by validator `producer` with its own key.
fn after_tip(blocks: &[Arc<ChainBlock>], producer: u8, transactions: &[Vec<u8>]) -> ChainBlock {
    let tip = blocks.last().unwrap();
    block_with_body(
        &identity(),
        tip.height() + 1,
        *tip.id.as_bytes(),
        producer,
        seed(producer, 0),
        0,
        transactions,
    )
}

fn post_block_request(block: &ChainBlock) -> Vec<u8> {
    ClientRequest::PostBlock {
        block: block.bytes.clone(),
    }
    .encode(&headers())
}

fn post_answer(bytes: &[u8]) -> (bool, u32) {
    let answer = PostBlockResponse::decode(bytes).unwrap();
    (answer.status.unwrap(), answer.height.unwrap())
}

#[tokio::test]
async fn a_posted_block_goes_to_the_node_with_the_address_and_the_verified_node_id_of_its_sender() {
    let blocks = chain(9, 0);
    let bench = bench(blocks.clone());
    let next = after_tip(&blocks, producer_of(10), &[]);
    let id = Some([5; 32]);
    let answer = (bench.ask_as(RouteId::PostBlock, post_block_request(&next), caller(), id)).await;
    assert_eq!(post_answer(&answer.unwrap()), (true, 9));
    let from = heartwood_p2p::scoring::Source {
        ip: caller(),
        node_id: id,
    };
    assert_eq!(bench.node.incoming_from(), [from]);
    // The socket it came on goes with it.
    assert_eq!(bench.node.incoming_sessions(), [SessionId(1)]);
}

/// `block` with the last byte of its bytes changed: the same header and id, another copy.
fn another_copy(block: &ChainBlock) -> ChainBlock {
    let mut bytes = block.bytes.clone();
    *bytes.last_mut().unwrap() ^= 1;
    ChainBlock::read(&bytes).expect("the copy still reads")
}

#[tokio::test]
async fn a_second_copy_of_a_seen_block_is_handed_over_and_only_the_same_copy_is_a_ping() {
    let blocks = chain(9, 0);
    let bench = bench_of(
        ServedNode::new(blocks.clone()).keeping_pings(),
        ScoreRules::default(),
        HiddenPeers::new([]),
    );
    let next = after_tip(&blocks, producer_of(10), &[]);
    let other = another_copy(&next);
    assert_eq!(other.id, next.id);
    assert_ne!(other.bytes, next.bytes);
    let post = |block: &ChainBlock| bench.ask(RouteId::PostBlock, post_block_request(block));
    assert_eq!(post_answer(&post(&next).await.unwrap()), (true, 9));
    // Another copy of the block under the same id is not the copy the node was handed: it is
    // handed over too, and a later post of the first copy is still a ping.
    assert_eq!(post_answer(&post(&other).await.unwrap()), (true, 9));
    let handed: Vec<_> = bench
        .node
        .incoming()
        .iter()
        .map(|b| b.0.bytes.clone())
        .collect();
    assert_eq!(handed, [next.bytes.clone(), other.bytes.clone()]);
    assert_eq!(post_answer(&post(&next).await.unwrap()), (true, 9));
    assert_eq!(bench.node.incoming().len(), 2, "the same copy is a ping");
}

#[tokio::test]
async fn a_peers_block_that_chains_to_the_tip_and_is_by_a_seated_validator_goes_to_the_node() {
    let blocks = chain(9, 0);
    let bench = bench(blocks.clone());
    let next = after_tip(&blocks, producer_of(10), &[]);
    let answer = bench
        .ask(RouteId::PostBlock, post_block_request(&next))
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (true, 9));
    let handed = bench.node.incoming();
    assert_eq!(handed.len(), 1);
    assert_eq!((handed[0].0.id, handed[0].1), (next.id, false));
}

#[tokio::test]
async fn a_peers_block_that_does_not_chain_or_has_no_seated_producer_is_answered_false() {
    let blocks = chain(9, 0);
    let bench = bench(blocks.clone());
    // Two ahead of the tip: its parent is not the last downloaded block.
    let far = signed_block(
        &identity(),
        11,
        [9; 32],
        producer_of(11),
        seed(producer_of(11), 0),
        0,
    );
    let answer = bench
        .ask(RouteId::PostBlock, post_block_request(&far))
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (false, 9));
    // A producer no seat holds (validator 9 of five seats).
    let stranger = after_tip(&blocks, 9, &[]);
    let answer = bench
        .ask(RouteId::PostBlock, post_block_request(&stranger))
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (false, 9));
    assert!(bench.node.incoming().is_empty());
}

/// A block of another branch whose parent the node holds (a block at the tip's height on the
/// tip's parent, signed by its producer's valid key) is answered `false` and kept as its peer's
/// claim with the time it came; a block whose parent the node does not hold names nothing.
#[tokio::test]
async fn a_peers_block_on_another_branch_whose_parent_the_node_holds_is_kept_as_its_claim() {
    let blocks = chain(9, 0);
    let bench = bench(blocks.clone());
    let sibling = after_tip(&blocks[..8], producer_of(10), &[]);
    assert_eq!(sibling.height(), 9);
    let answer = bench
        .ask(RouteId::PostBlock, post_block_request(&sibling))
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (false, 9));
    let posted = bench.peers.posted.lock().unwrap().clone();
    assert_eq!(posted.len(), 1);
    assert_eq!(
        (posted[0].0, posted[0].1, posted[0].2),
        (caller(), sibling.id, 8)
    );
    let far = signed_block(
        &identity(),
        11,
        [9; 32],
        producer_of(11),
        seed(producer_of(11), 0),
        0,
    );
    let answer = bench
        .ask(RouteId::PostBlock, post_block_request(&far))
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (false, 9));
    assert_eq!(bench.peers.posted.lock().unwrap().len(), 1);
    assert!(bench.node.incoming().is_empty());
}

/// A posted block whose parent the node holds names a tip only when it can be that parent's child:
/// at the next height, later than it, by a producer with a seat, signed with that producer's key.
/// Any other is answered `false` as a claim is, and names nothing.
#[tokio::test]
async fn a_posted_block_that_cannot_follow_its_parent_names_no_tip() {
    let blocks = chain(9, 8);
    let bench = bench(blocks.clone());
    let parent = &blocks[7];
    let on_parent = |height: u32, producer: u8, signer: u8, tweak: u32| {
        let key = seed(signer, 0);
        signed_block(
            &identity(),
            height,
            *parent.id.as_bytes(),
            producer,
            key,
            tweak,
        )
    };
    let seated = producer_of(10);
    let higher = on_parent(20, producer_of(20), producer_of(20), 9);
    let same = on_parent(8, seated, seated, 17);
    // At height 9 with the parent's own time.
    let not_later = on_parent(9, seated, seated, 0);
    assert_eq!(not_later.header.timestamp, parent.header.timestamp);
    let no_seat = on_parent(9, 9, 9, 9);
    let by_another_key = on_parent(9, seated, producer_of(11), 9);
    for block in [&higher, &same, &not_later, &no_seat, &by_another_key] {
        let answer = bench
            .ask(RouteId::PostBlock, post_block_request(block))
            .await
            .unwrap();
        assert_eq!(post_answer(&answer), (false, 9));
    }
    assert!(bench.peers.posted.lock().unwrap().is_empty());
    assert!(bench.node.incoming().is_empty());
    // The sibling of the tip by the same producer, with its own key, does.
    let answer = bench
        .ask(
            RouteId::PostBlock,
            post_block_request(&on_parent(9, seated, seated, 9)),
        )
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (false, 9));
    assert_eq!(bench.peers.posted.lock().unwrap().len(), 1);
}

/// A second block for the slot of the tip by the tip's producer, on the tip's parent (signed with
/// the producer's valid key, its timestamp later in the same slot of eight seconds), is kept as
/// its peer's claim and handed to the node as well (docs/finality.md section 7, Demotion), which
/// takes it in as the second block of a pair.
#[tokio::test]
async fn a_posted_block_of_another_branch_for_a_held_slot_and_producer_is_handed_to_the_node() {
    let blocks = chain(9, 0);
    let bench = bench(blocks.clone());
    let tip = blocks.last().unwrap();
    let second = signed_block(
        &identity(),
        9,
        *blocks[7].id.as_bytes(),
        producer_of(9),
        seed(producer_of(9), 0),
        3,
    );
    assert_eq!(second.header.timestamp / 8, tip.header.timestamp / 8);
    assert_ne!(second.id, tip.id);
    let answer = bench
        .ask(RouteId::PostBlock, post_block_request(&second))
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (true, 9));
    let posted = bench.peers.posted.lock().unwrap().clone();
    assert_eq!((posted.len(), posted[0].1), (1, second.id));
    let handed = bench.node.incoming();
    assert_eq!(handed.len(), 1);
    assert_eq!((handed[0].0.id, handed[0].1), (second.id, false));
}

/// A block of another branch by the producer of a held block but in another slot, or by another
/// producer in the slot of a held block, is only its peer's claim: nothing is handed to the node.
#[tokio::test]
async fn a_posted_block_of_another_branch_by_another_producer_is_only_a_claim() {
    let blocks = chain(9, 0);
    let bench = bench(blocks.clone());
    let parent = *blocks[7].id.as_bytes();
    let later = signed_block(
        &identity(),
        9,
        parent,
        producer_of(9),
        seed(producer_of(9), 0),
        8,
    );
    let other = signed_block(
        &identity(),
        9,
        parent,
        producer_of(10),
        seed(producer_of(10), 0),
        3,
    );
    for block in [&later, &other] {
        let answer = bench
            .ask(RouteId::PostBlock, post_block_request(block))
            .await
            .unwrap();
        assert_eq!(post_answer(&answer), (false, 9));
    }
    assert_eq!(bench.peers.posted.lock().unwrap().len(), 2);
    assert!(bench.node.incoming().is_empty());
}

#[tokio::test]
async fn the_forgers_block_skips_the_chain_checks() {
    let blocks = chain(9, 0);
    let bench = bench(blocks);
    let far = signed_block(
        &identity(),
        12,
        [9; 32],
        producer_of(12),
        seed(producer_of(12), 0),
        0,
    );
    let answer = bench
        .ask_as(RouteId::PostBlock, post_block_request(&far), forger(), None)
        .await
        .unwrap();
    assert_eq!(post_answer(&answer), (true, 9));
    let handed = bench.node.incoming();
    assert_eq!((handed.len(), handed[0].1), (1, true));
}

#[tokio::test]
async fn a_block_with_more_transactions_than_a_block_may_hold_is_refused() {
    let blocks = chain(9, 0);
    let bench = bench(blocks.clone());
    let most = usize::try_from(BlockParams::DEFAULT.max_transactions).unwrap();
    let filler = |count: usize| -> Vec<Vec<u8>> { (0..count).map(|n| vec![n as u8; 4]).collect() };

    // The milestone sets no cap, so the specification's 150 applies: 150 pass, 151 do not.
    let full = after_tip(&blocks, producer_of(10), &filler(most));
    bench
        .ask(RouteId::PostBlock, post_block_request(&full))
        .await
        .expect("a block of 150 transactions is taken");
    let over = after_tip(&blocks, producer_of(10), &filler(most + 1));
    let refused = bench
        .ask(RouteId::PostBlock, post_block_request(&over))
        .await
        .expect_err("a block of 151 transactions is refused");
    assert!(is_validation_failure(&refused), "{refused:?}");
    assert_eq!(bench.node.incoming().len(), 1);
}

// ---- getUnconfirmedTransactions --------------------------------------------------------------

/// A pool transaction of `len` bytes whose id (the first 32 bytes in these tests) is `n`.
fn pool_transaction(n: u32, len: usize) -> Vec<u8> {
    let mut bytes = vec![0x11; len];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    bytes
}

fn unconfirmed_request(count_only: Option<bool>, exclude: Vec<[u8; 32]>) -> Vec<u8> {
    get_unconfirmed_transactions_encode_request(&UnconfirmedRequestInput {
        count_only,
        exclude,
        headers: wire_headers(),
    })
}

fn listing(answer: &[u8]) -> (u32, Vec<Vec<u8>>) {
    let reply = get_unconfirmed_transactions_decode_response(answer).unwrap();
    (reply.message.pool_size.unwrap(), reply.transactions)
}

#[tokio::test]
async fn unconfirmed_transactions_are_collated_without_the_excluded_and_validated_for_the_forger() {
    let bench = bench(chain(3, 0));
    let pool: Vec<Vec<u8>> = (0..20).map(|n| pool_transaction(n, 40)).collect();
    bench.node.pool(pool.clone());
    let exclude = |ns: &[u32]| -> Vec<[u8; 32]> {
        ns.iter()
            .map(|n| {
                let mut id = [0x11; 32];
                id[..4].copy_from_slice(&n.to_be_bytes());
                id
            })
            .collect()
    };

    let answer = bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, exclude(&[2, 5])),
        )
        .await
        .unwrap();
    let (size, transactions) = listing(&answer);
    assert_eq!(size, 20, "the pool's size counts the excluded ones");
    assert_eq!(transactions.len(), 18);
    assert!(!transactions.contains(&pool[2]) && !transactions.contains(&pool[5]));

    // The forger's collation is validated, a peer's is not.
    bench
        .ask_as(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, vec![]),
            forger(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(bench.node.collations(), [false, true]);
}

#[tokio::test]
async fn count_only_gives_the_pools_size_and_no_transaction_and_no_collation() {
    let bench = bench(chain(3, 0));
    bench
        .node
        .pool((0..7).map(|n| pool_transaction(n, 40)).collect());
    let answer = bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(Some(true), vec![]),
        )
        .await
        .unwrap();
    assert_eq!(listing(&answer), (7, vec![]));
    assert!(bench.node.collations().is_empty());
}

#[tokio::test]
async fn a_reply_holds_no_more_transactions_than_a_block_and_stays_inside_the_clients_limit() {
    let bench = bench(chain(3, 0));
    let params = BlockParams::DEFAULT;
    let most = usize::try_from(params.max_transactions).unwrap();

    // A pool of 200 small transactions: a block's worth (150) goes, the size says 200.
    bench
        .node
        .pool((0..200).map(|n| pool_transaction(n, 40)).collect());
    let answer = bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, vec![]),
        )
        .await
        .unwrap();
    let (size, transactions) = listing(&answer);
    assert_eq!((size, transactions.len()), (200, most));
    let reply = get_unconfirmed_transactions_decode_response(&answer).unwrap();
    assert!(check_unconfirmed(&reply, most).is_ok());

    // 140 transactions of 32,000 bytes are more than a block's payload (4,194,304 bytes): the
    // reply stops at the last whole transaction that fits, and fits the receive limit.
    bench
        .node
        .pool((0..140).map(|n| pool_transaction(n, 32_000)).collect());
    let answer = bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, vec![]),
        )
        .await
        .unwrap();
    let (size, transactions) = listing(&answer);
    assert_eq!((size, transactions.len()), (140, 131));
    let payload: usize = transactions.iter().map(Vec::len).sum();
    assert!(payload <= usize::try_from(params.max_payload).unwrap());
    let limit = limits::unconfirmed_reply_limit(params.max_payload, params.max_transactions);
    assert!(answer.len() <= limit, "{} against {limit}", answer.len());

    // A transaction above `block.maxTransactionBytes` fits no block and is not passed on.
    let oversized = usize::try_from(params.max_transaction_bytes).unwrap() + 1;
    bench.node.pool(vec![
        pool_transaction(1, 40),
        pool_transaction(2, oversized),
        pool_transaction(3, 40),
    ]);
    let answer = bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, vec![]),
        )
        .await
        .unwrap();
    let (_, transactions) = listing(&answer);
    assert_eq!(transactions.len(), 2);
}

#[tokio::test]
async fn an_exclusion_list_may_hold_fifteen_thousand_ids_and_no_more() {
    let bench = bench(chain(3, 0));
    let ids = |count: u32| -> Vec<[u8; 32]> {
        (0..count)
            .map(|n| {
                let mut id = [0; 32];
                id[..4].copy_from_slice(&n.to_be_bytes());
                id
            })
            .collect()
    };
    let at_the_limit = u32::try_from(limits::MAX_EXCLUSIONS).unwrap();
    bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, ids(at_the_limit)),
        )
        .await
        .expect("15,000 ids are taken");
    let refused = bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, ids(at_the_limit + 1)),
        )
        .await
        .expect_err("15,001 ids are refused");
    assert!(is_validation_failure(&refused), "{refused:?}");
}

// ---- postTransactions ------------------------------------------------------------------------

fn post_request(count: u32) -> Vec<u8> {
    post_transactions_encode_request(&PostTransactionsInput {
        transactions: (0..count).map(|n| pool_transaction(n, 40)).collect(),
        headers: wire_headers(),
    })
}

#[tokio::test]
async fn posted_transactions_go_to_the_pool_and_a_post_may_hold_a_thousand() {
    let bench = bench(chain(3, 0));
    let answer = bench
        .ask(RouteId::PostTransactions, post_request(3))
        .await
        .unwrap();
    let accepted = post_transactions_decode_response(&answer).unwrap();
    let expected: Vec<String> = (0..3)
        .map(|n| TransactionId(padded(&pool_transaction(n, 40))).to_hex())
        .collect();
    assert_eq!(accepted, expected);
    assert_eq!(bench.node.posted().len(), 3);
    // The node is told which peer the post came from.
    assert_eq!(bench.node.posted_from(), [caller()]);

    let most = u32::try_from(limits::MAX_TRANSACTIONS).unwrap();
    bench
        .ask(RouteId::PostTransactions, post_request(most))
        .await
        .expect("1,000 transactions are taken");
    let refused = bench
        .ask(RouteId::PostTransactions, post_request(most + 1))
        .await
        .expect_err("1,001 are refused");
    assert!(is_validation_failure(&refused), "{refused:?}");
    assert_eq!(
        bench.node.posted().len(),
        3 + 1_000,
        "the refused post reached no pool"
    );
}

fn padded(bytes: &[u8]) -> [u8; 32] {
    let mut id = [0_u8; 32];
    id[..bytes.len().min(32)].copy_from_slice(&bytes[..bytes.len().min(32)]);
    id
}

// ---- the failures a post counts --------------------------------------------------------------

fn failing(count: usize, rules: ScoreRules) -> Bench {
    let bench = bench_with(chain(3, 0), rules, HiddenPeers::new([]));
    bench
        .node
        .failing((0..count).map(|n| format!("failure {n}")).collect());
    bench
}

#[tokio::test]
async fn the_failures_a_post_counts_are_scored_and_a_flooding_peer_is_refused() {
    // Ten failures in one request: ten points each reach the line of 100 with the request.
    let bench = failing(10, ScoreRules::default());
    let refused = bench
        .ask(RouteId::PostTransactions, post_request(1))
        .await
        .expect_err("the tenth failure crosses the line");
    assert_eq!(
        (refused.status, refused.message.as_str()),
        (403, "Too many invalid signatures")
    );
    // Another peer with a few failures keeps its place and is answered.
    bench.node.failing(vec!["one failure".into(); 3]);
    bench
        .ask_as(
            RouteId::PostTransactions,
            post_request(1),
            local_peer(2),
            None,
        )
        .await
        .expect("answered");
    assert_eq!(bench.scoring.score(local_peer(2), START_MS), 30);
}

#[tokio::test]
async fn the_forger_is_never_scored_and_a_post_without_failures_scores_no_one() {
    let bench = failing(50, ScoreRules::default());
    bench
        .ask_as(RouteId::PostTransactions, post_request(1), forger(), None)
        .await
        .expect("answered");
    assert_eq!(bench.scoring.score(forger(), START_MS), 0);
    assert_eq!(bench.scoring.lines_written(), 0);

    let bench = failing(0, ScoreRules::default());
    bench
        .ask(RouteId::PostTransactions, post_request(1))
        .await
        .expect("answered");
    assert_eq!(bench.scoring.score(caller(), START_MS), 0);
    assert_eq!(bench.scoring.lines_written(), 0);
}

#[tokio::test]
async fn without_enforcement_the_failures_are_recorded_and_nothing_is_refused() {
    let recording = ScoreRules {
        enforce: false,
        ..ScoreRules::default()
    };
    let bench = failing(25, recording);
    for _ in 0..4 {
        bench
            .ask(RouteId::PostTransactions, post_request(1))
            .await
            .expect("answered");
    }
    assert_eq!(bench.scoring.would_have_banned(), 10);
}

#[tokio::test]
async fn a_node_that_changes_address_is_refused_by_its_id_and_a_block_of_addresses_by_its_subnet() {
    // One failure a post, each post from a new /24 but one node id: only the id sees them add up.
    let bench = failing(1, ScoreRules::default());
    let mut refusal = None;
    for n in 0..30_u8 {
        let ip = IpAddr::from([100, n, 0, 1]);
        let result = bench
            .ask_as(
                RouteId::PostTransactions,
                post_request(1),
                ip,
                Some([7; 32]),
            )
            .await;
        if let Err(refused) = result {
            refusal = Some((n, refused));
            break;
        }
    }
    let (at, refused) = refusal.expect("refused");
    assert_eq!(at, 9, "the tenth failure: 100 points, no time for decay");
    assert_eq!(refused.status, 403);
    assert!(!refused.ban_subnet);
    assert_eq!(bench.scoring.would_have_banned_node(), 1);

    // Nine failures a post: no address reaches 100 alone, and their block does at the sixth.
    let bench = failing(9, ScoreRules::default());
    let mut refusal = None;
    for n in 1..=20_u8 {
        let ip = IpAddr::from([100, 64, 0, n]);
        if let Err(refused) = bench
            .ask_as(RouteId::PostTransactions, post_request(1), ip, None)
            .await
        {
            refusal = Some((n, refused));
            break;
        }
    }
    let (at, refused) = refusal.expect("refused");
    assert_eq!(at, 6);
    assert!(refused.ban_subnet);
    assert_eq!(bench.scoring.would_have_banned(), 0);
}

// ---- over real TLS ---------------------------------------------------------------------------

async fn session_to(server: &Arc<heartwood_p2p::P2pServer>) -> Session {
    let config =
        Arc::new(TlsProfile::client_unpinned(&node_identity(2)).expect("a client configuration"));
    let near_server = Arc::clone(server);
    let dial: Dial = Arc::new(move |_| {
        let (client, served) = tokio::io::duplex(64 * 1024 * 1024);
        near_server.accept(Box::new(served), local_peer(2));
        let config = Arc::clone(&config);
        Box::pin(async move {
            let (stream, _) = tls::connect(config, client, Duration::from_secs(10))
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    });
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let address = SocketAddr::new(local_peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.expect("the session opens");
    session
}

#[tokio::test(start_paused = true)]
async fn the_peer_list_a_client_reads_over_tls_names_every_peer_with_its_id() {
    let node = Arc::new(ServedNode::new(chain(3, 0)));
    let peers = Arc::new(ListedPeers::default());
    for n in 0..5_u32 {
        peers.know(peer_at(n, 10 + n), Some(id_of(n)));
    }
    peers.know(peer_at(50, 1), None);
    let server = serve_with_peers(
        &node,
        server_options(),
        vec![],
        Arc::clone(&peers) as Arc<dyn PeerSide>,
    )
    .await;
    let session = session_to(&server).await;
    let reply = session
        .request(
            RouteId::GetPeers,
            get_peers_request(),
            Duration::from_secs(10),
            limits::SMALL_REPLY,
        )
        .await
        .expect("a reply");
    let listed = get_peers_decode_response(&reply).unwrap();
    let entries = check_peer_entries(&listed).expect("every entry carries its id");
    let ids: Vec<[u8; 32]> = entries.iter().map(|entry| entry.node_id).collect();
    assert_eq!(ids, (0..5).map(id_of).collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn getblocks_is_answered_twice_a_second_and_the_third_ends_the_socket_unanswered_by_the_node()
{
    let node = Arc::new(ServedNode::new(chain(12, 0)));
    let server = serve_with_peers(
        &node,
        server_options(),
        vec![],
        Arc::new(ListedPeers::default()) as Arc<dyn PeerSide>,
    )
    .await;
    let session = session_to(&server).await;
    let ask = |after: u32| {
        let request = ClientRequest::GetBlocks {
            last_block_height: NonZeroU32::new(after).unwrap(),
            block_limit: BlockLimit::new(2).unwrap(),
            headers_only: false,
        };
        session.request(
            RouteId::GetBlocks,
            request.encode(&headers()),
            Duration::from_secs(10),
            limits::MAX_MESSAGE_BYTES,
        )
    };
    assert_eq!(heights(&ask(1).await.unwrap()), [2, 3]);
    assert_eq!(heights(&ask(3).await.unwrap()), [4, 5]);
    // The third in the same second is over the limit: the server ends the socket (the reference
    // answers 429 and ends it) and the node is not asked.
    ask(5)
        .await
        .expect_err("the third in the same second is over the limit");
    assert_eq!(node.block_requests(), 2);
    assert_eq!(
        server.ban_reason(local_peer(2)),
        None,
        "one offence is not a ban"
    );
    // The client's own pacing (one request per peer every two seconds) stays under the limit.
    assert_eq!(limits::DOWNLOAD_SPACING, Duration::from_secs(2));
}

// ---- the milestone values a chain by slot names ---------------------------------------------

#[tokio::test]
async fn a_block_is_capped_by_the_block_parameters_the_chain_names_for_it() {
    let blocks = chain(9, 0);
    let capped = BlockParams {
        max_transactions: 2,
        ..BlockParams::DEFAULT
    };
    // By height the cap would be the specification's 150: the chain tells it is 2.
    let node = ServedNode::over(
        TestChain::new(blocks.clone()).with_block_params(capped),
        blocks.clone(),
    );
    let bench = bench_of(node, ScoreRules::default(), HiddenPeers::new([]));
    let filler = |count: usize| -> Vec<Vec<u8>> { (0..count).map(|n| vec![n as u8; 4]).collect() };
    let two = after_tip(&blocks, producer_of(10), &filler(2));
    bench
        .ask(RouteId::PostBlock, post_block_request(&two))
        .await
        .expect("a block of 2 transactions is taken");
    let three = after_tip(&blocks, producer_of(10), &filler(3));
    let refused = bench
        .ask(RouteId::PostBlock, post_block_request(&three))
        .await
        .expect_err("a block of 3 transactions is refused");
    assert!(is_validation_failure(&refused), "{refused:?}");
}

#[tokio::test]
async fn a_reply_holds_no_more_transactions_than_the_milestone_the_chain_names_for_its_tip() {
    let blocks = chain(3, 0);
    // The tip is under an entry of 3 transactions a block; by its height it would be 150.
    let entry = milestones_with_max_transactions(1_000, 3)
        .all()
        .last()
        .unwrap()
        .clone();
    let node = ServedNode::over(
        TestChain::new(blocks.clone()).with_tip_params(entry),
        blocks,
    );
    let bench = bench_of(node, ScoreRules::default(), HiddenPeers::new([]));
    bench
        .node
        .pool((0..10).map(|n| pool_transaction(n, 40)).collect());
    let answer = bench
        .ask(
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, vec![]),
        )
        .await
        .unwrap();
    let (size, transactions) = listing(&answer);
    assert_eq!((size, transactions.len()), (10, 3));
}

// ---- a peer whose chain conflicts with local finality ------------------------------------------

/// A bench over `blocks` whose controllers answer the peers sanctioned in the returned table (by
/// address, a period of ten minutes) as the sanction says, with the table's clock.
fn conflicted(
    blocks: Vec<Arc<ChainBlock>>,
) -> (
    Bench,
    Arc<heartwood_p2p::conflict::ConflictSanctions>,
    Arc<heartwood_kernel::ManualClock>,
) {
    let clock = Arc::new(heartwood_kernel::ManualClock::new(START_MS));
    let conflicts = Arc::new(heartwood_p2p::conflict::ConflictSanctions::new(
        Duration::from_secs(600),
        Arc::clone(&clock) as Arc<dyn heartwood_kernel::Clock>,
    ));
    let bench = bench(blocks);
    let controllers = bench.controllers.with_conflicts(Arc::clone(&conflicts));
    let bench = Bench {
        controllers,
        ..bench
    };
    (bench, conflicts, clock)
}

fn is_not_ready(refusal: &ServerRefusal) -> bool {
    (refusal.status, refusal.message.as_str()) == (499, "App is not ready")
}

#[tokio::test]
async fn in_its_minute_a_conflicting_peer_s_get_common_blocks_and_get_blocks_are_answered() {
    let blocks = chain(12, 0);
    let (bench, conflicts, clock) = conflicted(blocks.clone());
    assert!(conflicts.found(caller()));
    let id = hex::encode(blocks[4].id.as_bytes());
    let common = bench.ask(RouteId::GetCommonBlocks, common_request(vec![id.clone()]));
    assert_eq!(common_height(&common.await.unwrap()), Some((5, id)));
    let answer = bench.ask(RouteId::GetBlocks, blocks_request(5, Some(3)));
    assert_eq!(heights(&answer.await.unwrap()), [6, 7, 8]);
    // Once the minute has ended nothing is answered, and nothing is scored.
    clock.advance(60_000);
    let late = bench
        .ask(RouteId::GetBlocks, blocks_request(5, Some(3)))
        .await;
    assert!(is_not_ready(&late.unwrap_err()));
    assert_eq!(bench.scoring.score(caller(), START_MS + 60_000), 0);
    // Another caller is answered all along.
    let other = bench.ask_as(
        RouteId::GetBlocks,
        blocks_request(5, Some(3)),
        local_peer(9),
        None,
    );
    assert_eq!(heights(&other.await.unwrap()), [6, 7, 8]);
}

#[tokio::test]
async fn in_its_minute_a_conflicting_peer_s_thirteenth_get_blocks_is_answered_not_ready_and_the_socket_kept()
 {
    let (bench, conflicts, _clock) = conflicted(chain(12, 0));
    conflicts.found(caller());
    for page in 0..12 {
        let answer = bench
            .ask(RouteId::GetBlocks, blocks_request(1, Some(1)))
            .await;
        assert_eq!(heights(&answer.unwrap()), [2], "{page}");
    }
    let refused = bench
        .ask(RouteId::GetBlocks, blocks_request(1, Some(1)))
        .await;
    let refused = refused.unwrap_err();
    // 499 fails the request and leaves the socket open; no score, no ban.
    assert!(is_not_ready(&refused), "{refused:?}");
    assert!(!refused.ban_subnet && refused.sanctioned.is_none());
    assert_eq!(bench.scoring.score(caller(), START_MS), 0);
    // The status is still answered in the minute.
    assert!(
        bench
            .ask(RouteId::GetStatus, status_payload())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn in_its_minute_a_conflicting_peer_s_posted_block_is_not_handed_to_the_node() {
    let blocks = chain(9, 0);
    let (bench, conflicts, _clock) = conflicted(blocks.clone());
    conflicts.found(caller());
    let next = after_tip(&blocks, producer_of(10), &[]);
    let refused = bench
        .ask(RouteId::PostBlock, post_block_request(&next))
        .await;
    assert!(is_not_ready(&refused.unwrap_err()));
    assert!(bench.node.incoming().is_empty());
    for (route, payload) in [
        (RouteId::GetPeers, get_peers_request()),
        (RouteId::PostTransactions, post_request(1)),
    ] {
        let refused = bench.ask(route, payload).await.unwrap_err();
        assert!(is_not_ready(&refused), "{route:?}");
    }
    // The node's own forger is never judged.
    let forged = bench.ask_as(
        RouteId::PostBlock,
        post_block_request(&next),
        forger(),
        None,
    );
    assert!(forged.await.is_ok());
}

/// The getStatus payload the client sends.
fn status_payload() -> Vec<u8> {
    server_support::status_request(VERSION)
}

#[tokio::test]
async fn a_conflicting_peer_reads_the_tip_header_and_the_status_answer_has_no_other_member() {
    let blocks = chain(9, 0);
    let (bench, conflicts, _clock) = conflicted(blocks.clone());
    conflicts.found(caller());
    let answer = bench
        .ask(RouteId::GetStatus, status_payload())
        .await
        .unwrap();
    let reply = heartwood_p2p_wire::codecs::peer::get_status_decode_response(&answer).unwrap();
    // Every member named: a new member of the answer does not compile here.
    let heartwood_p2p_wire::codecs::peer::StatusReply {
        header,
        attestations,
    } = reply;
    let tip = blocks.last().unwrap();
    assert_eq!(
        header,
        heartwood_crypto::blocks::encode_header(&tip.header).unwrap()
    );
    assert!(attestations.is_empty());
}

/// The node id that the dials to the caller's address verified.
struct CallerKey([u8; 32]);

impl heartwood_p2p::seams::VerifiedKeys for CallerKey {
    fn verified_key(&self, ip: IpAddr) -> Option<heartwood_p2p::seams::VerifiedKey> {
        (ip == caller()).then(|| heartwood_p2p::seams::VerifiedKey {
            node_id: hex::encode(&self.0),
            pinned: false,
        })
    }
}

#[tokio::test]
async fn a_sanction_held_by_node_id_gates_the_requests_of_the_session_that_proved_that_node_id() {
    let blocks = chain(9, 0);
    let id = [7; 32];
    let clock = Arc::new(heartwood_kernel::ManualClock::new(START_MS));
    let conflicts = heartwood_p2p::conflict::ConflictSanctions::new(
        Duration::from_secs(600),
        Arc::clone(&clock) as Arc<dyn heartwood_kernel::Clock>,
    );
    let conflicts = Arc::new(conflicts.with_keys(Arc::new(CallerKey(id))));
    let bench = bench(blocks.clone());
    let controllers = bench.controllers.with_conflicts(Arc::clone(&conflicts));
    let bench = Bench {
        controllers,
        ..bench
    };
    assert!(conflicts.found(caller()));
    let next = after_tip(&blocks, producer_of(10), &[]);
    // In the minute the session of the node id has its fetch answered and nothing else.
    let status = bench.ask_as(RouteId::GetStatus, status_payload(), caller(), Some(id));
    assert!(status.await.is_ok());
    let unanswered = [
        (RouteId::PostBlock, post_block_request(&next)),
        (RouteId::GetPeers, get_peers_request()),
        (RouteId::PostTransactions, post_request(1)),
    ];
    for (route, payload) in unanswered.clone() {
        let refused = bench.ask_as(route, payload, caller(), Some(id)).await;
        assert!(is_not_ready(&refused.unwrap_err()), "{route:?}");
    }
    assert!(bench.node.incoming().is_empty());
    // The node id is held wherever it calls from; another node id at the address is not.
    let elsewhere = bench.ask_as(
        RouteId::PostBlock,
        post_block_request(&next),
        local_peer(9),
        Some(id),
    );
    assert!(is_not_ready(&elsewhere.await.unwrap_err()));
    let other = bench.ask_as(
        RouteId::GetPeers,
        get_peers_request(),
        caller(),
        Some([8; 32]),
    );
    assert!(other.await.is_ok());
    // Once the minute has ended no route of the node id is answered, on a session that is still
    // open; nothing is scored.
    clock.advance(60_000);
    let fifth = hex::encode(blocks[4].id.as_bytes());
    let fetch = [
        (RouteId::GetStatus, status_payload()),
        (RouteId::GetCommonBlocks, common_request(vec![fifth])),
        (RouteId::GetBlocks, blocks_request(5, Some(3))),
        (
            RouteId::GetUnconfirmedTransactions,
            unconfirmed_request(None, Vec::new()),
        ),
    ];
    for (route, payload) in fetch.into_iter().chain(unanswered) {
        let refused = bench.ask_as(route, payload, caller(), Some(id)).await;
        assert!(is_not_ready(&refused.unwrap_err()), "{route:?}");
    }
    assert_eq!(bench.scoring.score(caller(), START_MS + 60_000), 0);
}
