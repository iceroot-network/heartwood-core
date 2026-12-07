//! The blocks controller itself, behind the real server over TLS: seven stored blocks of 4,198,465
//! bytes (the largest a default block makes) are asked for in one getBlocks and the reply holds
//! four, cut by the byte limit derived from `block.maxPayload`; the rest follow in the next
//! request; a request beyond the tip gets an empty reply. The route handlers are the crate's own
//! controllers over a node that stores the blocks.
//!
//! No crafted input: the stored blocks are valid blocks of the block specification (the witness is
//! an honest signature of the header id) and every request is the client's own.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_crypto::blocks::{BlockHeader, BlockWitness, BodySummary, encode_block, header_id};
use heartwood_p2p::attestation_links::AttestationLinks;
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::errors::SessionError;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::nes::{ConnectOptions, Session};
use heartwood_p2p::node_services::{NodeServices, PeerSide};
use heartwood_p2p::options::P2pOptions;
use heartwood_p2p::server::controllers::{ControllerParts, Controllers};
use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::server::{P2pServer, ServerParts};
use heartwood_p2p::status_server::StatusServer;
use heartwood_p2p::testing::server::FakeNode;
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{Dial, Stream};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::{ListedBlock, get_blocks_decode_response};
use heartwood_p2p_wire::limits;
use heartwood_p2p_wire::replies::check_blocks;
use heartwood_p2p_wire::requests::{BlockLimit, ClientRequest, Headers};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use server_support::*;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);
const BLOCK_BYTES: usize = 4_198_465;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// `count` chained blocks from height 2, each with 150 transactions of filler (4,194,304 bytes) and
/// an honest witness.
fn full_blocks(count: usize) -> Vec<ListedBlock> {
    let seed = MlDsaSeed::from_bytes(Zeroizing::new([5; 32]));
    let mut previous = [1; 32];
    let mut listed = Vec::new();
    for n in 0..count {
        let mut header = BlockHeader::genesis(
            [1; 32],
            &BodySummary {
                count: 150,
                payload_length: 4_194_304,
                payload_root: [0; 32],
                witness_root: [0; 32],
            },
        );
        header.height = u32::try_from(n + 2).unwrap();
        header.timestamp = header.height * 8;
        header.previous_block = previous;
        let id = header_id(&header).unwrap();
        previous = *id.as_bytes();
        let witness = BlockWitness::Signature(mldsa::sign_hedged(&seed, id.as_bytes()).unwrap());
        // 149 transactions of 27,962 bytes and one of 27,966: 4,194,304 in all.
        let bodies: Vec<Vec<u8>> = (0..150)
            .map(|i| vec![0xc3; if i == 149 { 27_966 } else { 27_962 }])
            .collect();
        listed.push(ListedBlock {
            block: encode_block(&header, &witness, &bodies).unwrap(),
        });
    }
    listed
}

/// A server whose handlers are the crate's controllers over a node that stores `blocks`.
async fn serve(blocks: Vec<ListedBlock>) -> Arc<P2pServer> {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let fakes = Fakes::new();
    let node = Arc::new(FakeNode::new(
        heartwood_p2p::testing::server::FakeChain::at(10, devnet().0, devnet().1).unwrap(),
    ));
    node.set_stored_blocks(blocks);
    let services: Arc<dyn NodeServices> = node.clone();
    let attestation = Arc::new(AttestationLinks::new(
        Arc::clone(&services),
        fakes.clock.clone(),
    ));
    let status = Arc::new(StatusServer::new(
        Arc::clone(&services),
        Arc::clone(&attestation),
        fakes.clock.clone(),
    ));
    let controllers = Controllers::new(ControllerParts {
        node: Arc::clone(&services),
        peers: fakes.peers.clone() as Arc<dyn PeerSide>,
        attestation,
        status,
        clock: fakes.clock.clone(),
        options: Arc::new(P2pOptions::default()),
        scoring: Arc::default(),
        hidden: Arc::new(HiddenPeers::new([])),
    });
    let parts = ServerParts {
        options: options(),
        node: services,
        peers: fakes.peers.clone(),
        handlers: Arc::new(controllers),
        events: fakes.events.clone(),
        scoring: Arc::default(),
    };
    let config = TlsProfile::server(&identity(1), Arc::new(AnyNode)).expect("a server");
    let wire = Wire::without_hello(Arc::new(config));
    Arc::new(
        P2pServer::bind_wire_with_clock(parts, fakes.clock.clone(), wire)
            .await
            .expect("a bound server"),
    )
}

async fn session(server: &Arc<P2pServer>) -> Session {
    let config =
        Arc::new(TlsProfile::client_unpinned(&identity(2)).expect("a client configuration"));
    let near_server = Arc::clone(server);
    let dial: Dial = Arc::new(move |_| {
        let (client, served) = tokio::io::duplex(64 * 1024 * 1024);
        near_server.accept(Box::new(served), peer(2));
        let config = Arc::clone(&config);
        Box::pin(async move {
            let (stream, _) = tls::connect(config, client, LIMIT)
                .await
                .map_err(io::Error::other)?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    });
    let options = ConnectOptions {
        retries: 0,
        ..ConnectOptions::default()
    };
    let address = SocketAddr::new(peer(1), 4002);
    let hook = Arc::new(|_: SessionError| {});
    let (session, connected) = Session::connect(address, options, hook, dial);
    connected.await.expect("the session opens");
    session
}

/// The relay answers a source two getBlocks a second: the next request waits the pacing of the
/// download.
const PACING: Duration = Duration::from_secs(2);

/// The heights of the blocks a getBlocks after `after` for `limit` blocks returns, and the size
/// of the reply.
async fn heights(session: &Session, after: u32, limit: u32) -> (Vec<u32>, usize) {
    tokio::time::sleep(PACING).await;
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
            Duration::from_secs(120),
            limits::MAX_MESSAGE_BYTES,
        )
        .await
        .expect("a reply within the message limit");
    let mut listed = get_blocks_decode_response(&reply).unwrap();
    check_blocks(&mut listed).expect("the reply passes its check");
    let heights = listed
        .iter()
        .map(|listed| ChainBlock::decode(&listed.block).unwrap().height())
        .collect();
    (heights, reply.len())
}

#[tokio::test(start_paused = true)]
async fn seven_stored_blocks_of_the_largest_size_come_four_at_a_time() {
    let blocks = full_blocks(7);
    assert!(
        blocks
            .iter()
            .all(|listed| listed.block.len() == BLOCK_BYTES)
    );
    let server = serve(blocks).await;
    let session = session(&server).await;

    // The tip of the fake chain is at height 10; the blocks stored are 2 to 8.
    let (first, size) = heights(&session, 1, 400).await;
    assert_eq!(first, [2, 3, 4, 5], "the byte limit cuts the reply at four");
    assert_eq!(size, 4 * (BLOCK_BYTES + 4));
    assert!(size <= limits::response_room());

    let (second, size) = heights(&session, 5, 400).await;
    assert_eq!(second, [6, 7, 8], "the rest follow");
    assert_eq!(size, 3 * (BLOCK_BYTES + 4));

    // A count below the byte limit rules.
    let (two, _) = heights(&session, 1, 2).await;
    assert_eq!(two, [2, 3]);

    // Above the tip: nothing.
    let (none, _) = heights(&session, 10, 400).await;
    assert!(none.is_empty());
}
