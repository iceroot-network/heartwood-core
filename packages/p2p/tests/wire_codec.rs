//! The wire's byte limits over TLS: every public route carries a request at its limit and refuses
//! one byte more, a reply travels at the message limit and no further, and a synthetic catch-up
//! of 400 blocks, full ones included, is cut by the byte limit and arrives whole within the
//! pacing of the download. The connections are in-memory pipes under the node's TLS profile, so
//! each message is a TLS record stream of the real profile. No crafted input: every payload is a
//! valid message, padded with a field a decoder skips, or a valid block; an over-limit payload is
//! only longer.
//!
//! `make id-wire-codec` runs this file.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, BodySummary, encode_block, header_id,
};
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::rate_limiter::RateLimiter;
use heartwood_p2p::scoring::{ScoreRules, Scoring};
use heartwood_p2p::server::seams::{RouteHandlers, ServerRefusal, ServerRequest};
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::server::{P2pServer, ServerParts};
use heartwood_p2p::testing::server::{StubAnswer, StubHandlers};
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::{
    ListedBlock, cut_to_limit, get_blocks_decode_request, get_blocks_decode_response,
    get_blocks_encode_response,
};
use heartwood_p2p_wire::limits::{self, BlockParams};
use heartwood_p2p_wire::replies::check_blocks;
use heartwood_p2p_wire::requests::{BlockLimit, ClientRequest, Headers};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use rustls::{ClientConfig, ServerConfig};
use server_support::*;
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(120);
const MAX_MESSAGE: usize = limits::MAX_MESSAGE_BYTES;

fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

fn server_config() -> Arc<ServerConfig> {
    let config = TlsProfile::server(&identity(1), Arc::new(AnyNode));
    Arc::new(config.expect("a server configuration"))
}

/// A client configuration with a node key of its own: a ban follows the node id, so each client
/// that is refused has to be another node.
fn client_config(n: u8) -> Arc<ClientConfig> {
    let config = TlsProfile::client_unpinned(&identity(n));
    Arc::new(config.expect("a client configuration"))
}

/// A bound server over the fakes whose route handlers are `handlers`, taking TLS only.
async fn serve(handlers: Arc<dyn RouteHandlers>) -> (Arc<P2pServer>, Fakes) {
    serve_with(handlers, None).await
}

/// As [`serve`], under a milestone whose `block.maxPayload` is `max_payload`.
async fn serve_with(
    handlers: Arc<dyn RouteHandlers>,
    max_payload: Option<u32>,
) -> (Arc<P2pServer>, Fakes) {
    let mut fakes = Fakes::new();
    if let Some(max_payload) = max_payload {
        let (_, network) = devnet();
        let milestones = serde_json::json!({"milestones": [{
            "height": 1, "activeValidators": 53, "blockTime": 8,
            "p2p.minimumVersions": [">=4.3.0"], "block.maxPayload": max_payload,
        }]});
        let milestones =
            heartwood_crypto::Milestones::load(&milestones.to_string(), network.hrp).unwrap();
        let chain = heartwood_p2p::testing::server::FakeChain::at(10, milestones, network).unwrap();
        fakes.node = Arc::new(heartwood_p2p::testing::server::FakeNode::new(chain));
    }
    let parts = ServerParts {
        options: options(),
        node: fakes.node.clone(),
        peers: fakes.peers.clone(),
        handlers,
        events: fakes.events.clone(),
        // The reference's ban at once, so that the refusal's own text is the ban's reason.
        scoring: Arc::new(Scoring::new(ScoreRules {
            enforce: false,
            ..ScoreRules::default()
        })),
    };
    let wire = Wire::without_hello(server_config());
    let server = P2pServer::bind_wire_with_clock(parts, fakes.clock.clone(), wire)
        .await
        .expect("a bound server");
    (Arc::new(server), fakes)
}

/// Streams to the server's in-memory accept as seen from `ip`, each under a TLS handshake.
fn memory_wss(server: &Arc<P2pServer>, ip: IpAddr) -> Dial {
    let last = match ip {
        IpAddr::V4(v4) => v4.octets()[3],
        IpAddr::V6(_) => 0,
    };
    let (server, config) = (Arc::clone(server), client_config(last.wrapping_add(100)));
    Arc::new(move |_| {
        let (client, served) = tokio::io::duplex(64 * 1024 * 1024);
        server.accept(Box::new(served), ip);
        let config = Arc::clone(&config);
        Box::pin(async move {
            let (stream, _) = tls::connect(config, client, LIMIT)
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    })
}

async fn session(server: &Arc<P2pServer>, ip: IpAddr) -> Session {
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let address = SocketAddr::new(peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, memory_wss(server, ip));
    connected.await.expect("the session opens");
    session
}

/// `payload` padded with protobuf fields no message declares, to exactly `total` bytes: a valid
/// message, whose decoder skips the fields.
fn padded(mut payload: Vec<u8>, total: usize) -> Vec<u8> {
    // Field 15, wire type 2: the tag byte, a varint length, the bytes.
    let varint_len = |n: usize| (usize::BITS - n.max(1).leading_zeros()).div_ceil(7) as usize;
    let mut need = total
        .checked_sub(payload.len())
        .expect("room for the message");
    while need > 0 {
        assert!(need >= 2, "no field is one byte long");
        // A single field of `need` bytes, unless its length cannot be written in that size (a
        // length of 128 or 16,384 and so on skips a size): then an empty field first.
        let data = (1..=5)
            .filter_map(|prefix| need.checked_sub(prefix + 1))
            .find(|&data| varint_len(data) + data + 1 == need);
        let data = data.unwrap_or(0);
        payload.push(0x7a);
        let mut rest = data;
        loop {
            let byte = (rest & 0x7f) as u8;
            rest >>= 7;
            if rest == 0 {
                payload.push(byte);
                break;
            }
            payload.push(byte | 0x80);
        }
        payload.extend(std::iter::repeat_n(0xa5, data));
        need = total - payload.len();
    }
    assert_eq!(payload.len(), total);
    payload
}

/// The request of each public route that its schema accepts.
fn smallest(route: RouteId) -> Vec<u8> {
    let headers = Headers::new(VERSION, 4002).unwrap();
    let request = match route {
        RouteId::GetStatus => ClientRequest::GetStatus,
        RouteId::GetPeers => ClientRequest::GetPeers,
        RouteId::GetCommonBlocks => ClientRequest::GetCommonBlocks {
            ids: heartwood_p2p_wire::requests::CommonBlockIds::new(vec![BlockId::from_bytes(
                [3; 32],
            )])
            .unwrap(),
        },
        RouteId::GetBlocks => ClientRequest::GetBlocks {
            last_block_height: std::num::NonZeroU32::MIN,
            block_limit: BlockLimit::new(400).unwrap(),
            headers_only: false,
        },
        RouteId::GetUnconfirmedTransactions => {
            ClientRequest::GetUnconfirmedTransactions { exclude: vec![] }
        }
        RouteId::PostBlock => ClientRequest::PostBlock { block: vec![1; 8] },
        RouteId::PostTransactions => ClientRequest::PostTransactions {
            transactions: vec![vec![1; 8]],
        },
        _ => unreachable!("a public route"),
    };
    request.encode(&headers)
}

const PUBLIC: [RouteId; 7] = [
    RouteId::GetPeers,
    RouteId::GetCommonBlocks,
    RouteId::GetStatus,
    RouteId::GetBlocks,
    RouteId::PostBlock,
    RouteId::GetUnconfirmedTransactions,
    RouteId::PostTransactions,
];

// ---- the limits agree with the places that enforce them ------------------------------------

#[test]
fn the_constants_of_the_transport_are_the_specifications() {
    use heartwood_p2p::server::{ban_hammer, listener, session};
    assert_eq!(listener::MAX_MESSAGE, limits::MAX_MESSAGE_BYTES);
    assert_eq!(listener::MAX_BACKLOG, limits::MAX_UNWRITTEN_BYTES as u64);
    assert_eq!(listener::HEAD_TIMEOUT, limits::REQUEST_HEAD);
    assert_eq!(ban_hammer::SWEEP_AT, limits::BAN_LIST_SWEEP);
    assert_eq!(session::HEARTBEAT_INTERVAL, limits::HEARTBEAT_INTERVAL);
    assert_eq!(session::HEARTBEAT_TIMEOUT, limits::HEARTBEAT_TIMEOUT);
    assert_eq!(tls::HANDSHAKE_LIMIT, limits::HANDSHAKE);
    assert_eq!(heartwood_p2p::nes::DEFAULT_MAX_PAYLOAD, limits::SMALL_REPLY);
}

#[test]
fn the_download_pacing_is_the_previous_releases() {
    use heartwood_p2p::monitor::{DEFAULT_CHUNK_SIZE, DownloadPolicy};
    assert_eq!(DownloadPolicy::NODE.parallel, limits::DOWNLOAD_PARALLEL);
    assert_eq!(DownloadPolicy::NODE.chunk, DEFAULT_CHUNK_SIZE);
    assert_eq!(usize::try_from(DEFAULT_CHUNK_SIZE), Ok(limits::MAX_BLOCKS));
    // One getBlocks per peer every two seconds, and one getUnconfirmedTransactions.
    let outgoing = RateLimiter::outgoing(100, 25);
    for route in [RouteId::GetBlocks, RouteId::GetUnconfirmedTransactions] {
        let limit = outgoing.limit(Some(route)).expect("a limit");
        assert_eq!(
            (limit.points, limit.duration),
            (1, limits::DOWNLOAD_SPACING)
        );
    }
}

// ---- framing at every route's byte limit ---------------------------------------------------

/// A request at `size` bytes on `route` from `ip`: the answer, and the reason the address was
/// banned for, if it was.
async fn ask(
    server: &Arc<P2pServer>,
    route: RouteId,
    ip: IpAddr,
    size: usize,
) -> (Result<Vec<u8>, SessionError>, Option<String>) {
    let connected = session(server, ip).await;
    let answer = connected
        .request(route, padded(smallest(route), size), ANSWER, 0)
        .await;
    (answer, server.ban_reason(ip))
}

const ROUTE_REFUSAL: &str = "Payload content length greater than maximum allowed";

#[tokio::test(start_paused = true)]
async fn every_public_route_with_its_own_limit_carries_a_request_at_it_and_refuses_one_byte_more() {
    start();
    let handlers = Arc::new(StubHandlers::default());
    let (server, _fakes) = serve(handlers.clone()).await;
    for (n, route) in PUBLIC.into_iter().enumerate() {
        let limit = usize::try_from(route.max_bytes().unwrap()).unwrap();
        if limit >= MAX_MESSAGE {
            continue;
        }
        handlers.answer(route, StubAnswer::Payload(vec![n as u8 + 1]));
        let (answer, banned) = ask(&server, route, peer(10 + n as u8), limit).await;
        assert_eq!(answer, Ok(vec![n as u8 + 1]), "{} at {limit}", route.id());
        assert_eq!(banned, None);
        let (answer, banned) = ask(&server, route, peer(30 + n as u8), limit + 1).await;
        assert!(answer.is_err(), "{} took {} bytes", route.id(), limit + 1);
        let reason = banned.unwrap_or_default();
        assert_eq!(
            reason,
            format!("{ROUTE_REFUSAL}: {limit}"),
            "{}",
            route.id()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_block_post_carries_the_message_limit_less_its_frame_and_no_more() {
    start();
    let handlers = Arc::new(StubHandlers::default());
    // A milestone whose blocks can fill a message: the derived limit is the route's, which is
    // the message limit.
    let (server, _fakes) = serve_with(handlers.clone(), Some(20_971_000)).await;
    let route = RouteId::PostBlock;
    assert_eq!(route.max_bytes(), Some(limits::POST_REQUEST));
    handlers.answer(route, StubAnswer::Payload(vec![7]));
    let room = limits::request_room(route.id().len());
    assert_eq!(room, 20_971_486);
    let (answer, banned) = ask(&server, route, peer(10), room).await;
    assert_eq!((answer, banned), (Ok(vec![7]), None));
    // One byte more is a message above the limit: the socket is closed by the message limit,
    // and the route's own limit, which is the same number, never speaks.
    let (answer, banned) = ask(&server, route, peer(11), room + 1).await;
    assert!(answer.is_err());
    assert_eq!(banned.as_deref(), Some("Max payload size exceeded"));
}

#[tokio::test(start_paused = true)]
async fn the_derived_limits_of_a_block_post_and_a_transaction_post_are_enforced() {
    start();
    let handlers = Arc::new(StubHandlers::default());
    let (server, _fakes) = serve(handlers.clone()).await;
    let params = BlockParams::DEFAULT;
    let cases = [
        (
            RouteId::PostBlock,
            limits::post_block_limit(params.max_block_bytes()),
        ),
        (
            RouteId::PostTransactions,
            limits::transactions_limit(40, params.max_transaction_bytes),
        ),
    ];
    for (n, (route, most)) in cases.into_iter().enumerate() {
        handlers.answer(route, StubAnswer::Payload(vec![9]));
        let ip = peer(50 + u8::try_from(n).unwrap());
        let ok = session(&server, ip).await;
        let at = padded(smallest(route), most);
        assert_eq!(ok.request(route, at, ANSWER, 0).await, Ok(vec![9]));
        let ip = peer(60 + u8::try_from(n).unwrap());
        let refused = session(&server, ip).await;
        let over = padded(smallest(route), most + 1);
        let answer = refused.request(route, over, ANSWER, 0).await;
        assert!(answer.is_err(), "{}: {answer:?}", route.id());
        let reason = server.ban_reason(ip).unwrap_or_default();
        assert_eq!(
            reason,
            format!("Payload content length greater than maximum allowed: {most}"),
            "{}",
            route.id()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_reply_travels_up_to_the_receive_limit_of_its_request_and_no_further() {
    start();
    let handlers = Arc::new(StubHandlers::default());
    let (server, _fakes) = serve(handlers.clone()).await;
    // The client's limit counts the whole message: the reply's frame is its 14-byte header.
    for (n, (route, limit)) in [
        (RouteId::GetStatus, limits::SMALL_REPLY),
        (RouteId::GetBlocks, MAX_MESSAGE),
    ]
    .into_iter()
    .enumerate()
    {
        let room = limit - limits::FRAME_HEADER_BYTES;
        for (extra, ok) in [(0, true), (1, false)] {
            let ip = peer(80 + u8::try_from(2 * n + extra).unwrap());
            handlers.answer(route, StubAnswer::Payload(vec![0x5a; room + extra]));
            let connected = session(&server, ip).await;
            let answer = connected
                .request(route, smallest(route), ANSWER, limit)
                .await;
            assert_eq!(
                answer.is_ok(),
                ok,
                "{} with {} bytes",
                route.id(),
                room + extra
            );
            if let Ok(bytes) = answer {
                assert_eq!(bytes.len(), room);
            }
        }
    }
}

// ---- a synthetic chain of full blocks ------------------------------------------------------

/// What the blocks of a synthetic chain hold.
#[derive(Clone, Copy)]
enum Body {
    /// No transaction.
    Empty,
    /// The most a default block holds: 150 transactions and 4,194,304 bytes of them.
    Full,
}

/// A chain of format-valid blocks from height 2: real headers chained by id, each witness an
/// ML-DSA-65 signature of its header id by one key, the transactions opaque filler that nothing
/// here reads. Bodies are built when a block is asked for.
struct Synthetic {
    headers: Vec<BlockHeader>,
    ids: Vec<BlockId>,
    witnesses: Vec<BlockWitness>,
    body: Body,
}

impl Synthetic {
    fn new(count: usize, body: Body) -> Synthetic {
        let seed = MlDsaSeed::from_bytes(Zeroizing::new([5; 32]));
        let (transactions, payload) = match body {
            Body::Empty => (0, 0),
            Body::Full => (150, 4_194_304),
        };
        let mut previous = [1; 32];
        let (mut headers, mut ids, mut witnesses) = (vec![], vec![], vec![]);
        for n in 0..count {
            let mut header = BlockHeader::genesis(
                [1; 32],
                &BodySummary {
                    count: transactions,
                    payload_length: payload,
                    payload_root: [0; 32],
                    witness_root: [0; 32],
                },
            );
            header.height = u32::try_from(n + 2).unwrap();
            header.timestamp = header.height * 8;
            header.previous_block = previous;
            let id = header_id(&header).unwrap();
            previous = *id.as_bytes();
            let signature = mldsa::sign_hedged(&seed, id.as_bytes()).unwrap();
            witnesses.push(BlockWitness::Signature(signature));
            headers.push(header);
            ids.push(id);
        }
        Synthetic {
            headers,
            ids,
            witnesses,
            body,
        }
    }

    /// The block at index `n`, as bytes.
    fn block(&self, n: usize) -> ListedBlock {
        let bodies: Vec<Vec<u8>> = match self.body {
            Body::Empty => vec![],
            // 149 transactions of 27,962 bytes and one of 27,966: 4,194,304 in all.
            Body::Full => (0..150)
                .map(|i| vec![0xc3; if i == 149 { 27_966 } else { 27_962 }])
                .collect(),
        };
        let bytes = encode_block(&self.headers[n], &self.witnesses[n], &bodies).unwrap();
        ListedBlock { block: bytes }
    }
}

/// A server that answers getBlocks from a synthetic chain, cutting the reply as the controller
/// does, and every other route with nothing.
struct Serving {
    chain: Arc<Synthetic>,
    limit: usize,
    /// The blocks the chain was asked to make, per request.
    made: std::sync::Mutex<Vec<usize>>,
}

impl RouteHandlers for Serving {
    fn handle(
        &self,
        route: RouteId,
        request: ServerRequest,
    ) -> BoxFuture<'_, Result<Vec<u8>, ServerRefusal>> {
        Box::pin(async move {
            if route != RouteId::GetBlocks {
                return Ok(Vec::new());
            }
            let asked = get_blocks_decode_request(&request.payload).unwrap();
            let after = asked.last_block_height.unwrap() as usize;
            let count = asked.block_limit.unwrap() as usize;
            // Heights start at 2: the block of height h is index h - 2, the first wanted is after.
            let first = after.saturating_sub(1);
            let made = std::cell::Cell::new(0_usize);
            let wanted = (first..self.chain.headers.len()).take(count).map(|n| {
                made.set(made.get() + 1);
                self.chain.block(n)
            });
            let sent = cut_to_limit(wanted, self.limit);
            self.made.lock().unwrap().push(made.get());
            Ok(get_blocks_encode_response(&sent))
        })
    }
}

/// One getBlocks round trip: the blocks of the reply, read as the client reads them.
async fn get_blocks(session: &Session, after: u32, limit: u32) -> (usize, Vec<ChainBlock>) {
    let headers = Headers::new(VERSION, 4002).unwrap();
    let request = ClientRequest::GetBlocks {
        last_block_height: std::num::NonZeroU32::new(after).unwrap(),
        block_limit: BlockLimit::new(limit).unwrap(),
        headers_only: false,
    };
    let reply = session
        .request(
            RouteId::GetBlocks,
            request.encode(&headers),
            ANSWER,
            MAX_MESSAGE,
        )
        .await
        .expect("a reply within the message limit");
    let size = reply.len();
    let mut listed = get_blocks_decode_response(&reply).unwrap();
    check_blocks(&mut listed).expect("the reply passes its check");
    let blocks = listed
        .iter()
        .map(|listed| ChainBlock::decode(&listed.block).expect("a block of the specification"))
        .collect();
    (size, blocks)
}

#[tokio::test(start_paused = true)]
async fn a_request_for_400_full_blocks_is_cut_to_four_by_the_byte_limit() {
    start();
    let params = BlockParams::DEFAULT;
    let chain = Arc::new(Synthetic::new(400, Body::Full));
    let serving = Arc::new(Serving {
        chain: Arc::clone(&chain),
        limit: params.block_reply_limit(),
        made: std::sync::Mutex::default(),
    });
    let (server, _fakes) = serve(serving.clone()).await;
    let connected = session(&server, peer(2)).await;
    let (size, blocks) = get_blocks(&connected, 1, 400).await;
    assert_eq!(blocks.len(), 4);
    assert_eq!(size, 4 * (4_198_465 + 4));
    assert!(size <= limits::block_reply_limit(params.max_block_bytes()));
    assert!(size <= limits::response_room());
    let heights: Vec<u32> = blocks.iter().map(ChainBlock::height).collect();
    assert_eq!(heights, [2, 3, 4, 5]);
    for (block, id) in blocks.iter().zip(&chain.ids) {
        assert_eq!(&block.id, id);
        assert_eq!(block.header.number_of_transactions, 150);
        assert_eq!(block.bytes.len(), 4_198_465);
    }
    // The server made the four that went and the one that did not fit, no more of the 400.
    assert_eq!(*serving.made.lock().unwrap(), [5]);
}

#[tokio::test(start_paused = true)]
async fn four_hundred_small_blocks_come_in_one_reply() {
    start();
    let params = BlockParams::DEFAULT;
    let chain = Arc::new(Synthetic::new(400, Body::Empty));
    let serving = Arc::new(Serving {
        chain,
        limit: params.block_reply_limit(),
        made: std::sync::Mutex::default(),
    });
    let (server, _fakes) = serve(serving.clone()).await;
    let connected = session(&server, peer(2)).await;
    let (size, blocks) = get_blocks(&connected, 1, 400).await;
    assert_eq!(blocks.len(), 400);
    assert_eq!(size, 400 * (3_561 + 4));
    assert_eq!(blocks.last().map(ChainBlock::height), Some(401));
    assert_eq!(*serving.made.lock().unwrap(), [400]);
}

#[tokio::test(start_paused = true)]
async fn a_catch_up_of_400_full_blocks_arrives_whole_within_the_pacing() {
    start();
    let params = BlockParams::DEFAULT;
    let chain = Arc::new(Synthetic::new(400, Body::Full));
    let serving = Arc::new(Serving {
        chain: Arc::clone(&chain),
        limit: params.block_reply_limit(),
        made: std::sync::Mutex::default(),
    });
    let (server, _fakes) = serve(serving.clone()).await;
    let connected = session(&server, peer(2)).await;
    let started = Instant::now();
    let (mut have, mut requests) = (1_u32, 0_u32);
    let (mut ids, mut pacing) = (Vec::new(), RateLimiter::outgoing(100, 25));
    let source = IpAddr::from([192, 0, 2, 77]);
    while usize::try_from(have - 1).unwrap() < chain.headers.len() {
        // The client's own limiter: one getBlocks per peer every two seconds.
        while pacing.has_exceeded(source, RouteId::GetBlocks, Instant::now()) {
            sleep(Duration::from_millis(100)).await;
        }
        pacing
            .consume(source, RouteId::GetBlocks, Instant::now())
            .expect("a point is free");
        let (size, blocks) = get_blocks(&connected, have, 400).await;
        requests += 1;
        assert!(!blocks.is_empty(), "a reply holds at least one block");
        assert!(size <= limits::response_room());
        for block in &blocks {
            assert_eq!(block.height(), have + 1, "the heights follow one another");
            have = block.height();
            ids.push(block.id);
        }
    }
    assert_eq!(have, 401);
    assert_eq!(ids, chain.ids, "every block arrived, in order");
    // 400 blocks at four to a reply: 100 requests, 2 s apart.
    assert_eq!(requests, 100);
    assert!(started.elapsed() >= limits::DOWNLOAD_SPACING * 99);
    // Each request made five blocks at most: the four that went and the one that did not fit.
    let made = serving.made.lock().unwrap();
    assert!(made.iter().all(|&n| n <= 5), "{made:?}");
}
