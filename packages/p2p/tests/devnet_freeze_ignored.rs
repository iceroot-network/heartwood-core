//! The freeze of a devnet relay (`devnet.frozen`) in a build WITHOUT the `devnet` feature, the
//! features a release build has: the field, its reader and both of its refusals do not exist, so
//! the `devnet` block of a p2p entry is an unknown key that the reader allows and ignores. A p2p
//! entry that names `"frozen": true` in its `devnet` block parses to the same options as the entry
//! without the block, and the relay's controllers built from those options take a posted block as
//! a relay without the key does: the production postBlock path keeps it as the peer's claim and
//! hands it to the node.
//!
//! The plain workspace test run builds this file (the workspace enables `difftest` for the harness
//! and no member enables `devnet`); a build with `devnet` compiles it empty, as `devnet_frozen`
//! covers the freeze there.
//!
//! Every block is built with the production encoders and signed once by its producer's key; the
//! request is a stock client's and the reply is the production controllers' answer.

#![cfg(all(feature = "node", feature = "difftest", not(feature = "devnet")))]

mod chain_support;
mod server_support;

use std::net::IpAddr;
use std::sync::Arc;

use chain_support::served_node::{ListedPeers, ServedNode, controllers_with};
use chain_support::*;
use heartwood_p2p::P2pOptions;
use heartwood_p2p::hidden::HiddenPeers;
use heartwood_p2p::node_services::PeerSide;
use heartwood_p2p::server::seams::{RouteHandlers, ServerRequest, SessionId};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::messages::Proto;
use heartwood_p2p_wire::messages::blocks::PostBlockResponse;
use heartwood_p2p_wire::requests::{ClientRequest, Headers};
use serde_json::{Value, json};
use server_support::VERSION;

/// The p2p entry the devnet test peer writes for its copy (`tools/devnet_testpeer.py`,
/// `derive_copy`), with the `devnet` block when `devnet` is true.
fn entry(devnet: bool) -> Value {
    let mut entry = json!({
        "remoteAccess": ["127.11.9.116"],
        "disableDiscovery": false,
    });
    if devnet {
        let block = json!({"addressing": "alias", "address": "127.11.9.16", "frozen": true});
        entry["devnet"] = block;
    }
    entry
}

/// The options of `entry` as the relay reads them, with the node's version.
fn read(entry: &Value) -> P2pOptions {
    let mut options = P2pOptions::from_json(entry).expect("the entry parses");
    options.version = VERSION.to_owned();
    options
}

#[test]
fn a_frozen_entry_parses_to_the_options_of_the_entry_without_the_block() {
    let with = read(&entry(true));
    let without = read(&entry(false));
    assert_eq!(with, without);
    // Nothing of the block reaches the options: no devnet addressing here either.
    assert_eq!(with.host, P2pOptions::default().host);
    // The runtime guard a relay runs at every start has no freeze to refuse, on any network.
    for network in ["devnet", "testnet", "mainnet"] {
        assert_eq!(heartwood_p2p::devnet::guard(&with, network), Ok(()));
    }
}

fn caller() -> IpAddr {
    IpAddr::from([192, 0, 2, 200])
}

/// The answer, the claims the peer side kept and the blocks handed to the node when a peer posts
/// `block` to a relay that stores `ours` and reads the p2p entry `entry`.
async fn post(
    ours: &[Arc<heartwood_p2p::chain::ChainBlock>],
    entry: &Value,
    block: &heartwood_p2p::chain::ChainBlock,
) -> ((bool, u32), Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let node = Arc::new(ServedNode::new(ours.to_vec()));
    let peers = Arc::new(ListedPeers::default());
    let side = Arc::clone(&peers) as Arc<dyn PeerSide>;
    let hidden = HiddenPeers::new([]);
    let controllers = controllers_with(&node, side, Arc::default(), hidden, read(entry));
    let payload = ClientRequest::PostBlock {
        block: block.bytes.clone(),
    }
    .encode(&Headers::new(VERSION, 4002).unwrap());
    let request = ServerRequest {
        payload,
        ip: caller(),
        session: SessionId(1),
        from_forger: false,
        node_id: None,
    };
    let answer = (controllers.handle(RouteId::PostBlock, request).await).expect("an answer");
    let answer = PostBlockResponse::decode(&answer).unwrap();
    let answer = (answer.status.unwrap(), answer.height.unwrap());
    let claims = peers
        .posted
        .lock()
        .unwrap()
        .iter()
        .map(|c| *c.1.as_bytes())
        .collect();
    let handed = node
        .incoming()
        .iter()
        .map(|(b, _)| *b.id.as_bytes())
        .collect();
    (answer, claims, handed)
}

#[tokio::test]
async fn a_relay_that_reads_a_frozen_entry_takes_a_posted_block() {
    let ours = chain(9, 0);
    // A second block for the slot of the tip by the tip's producer, on the tip's parent, signed
    // with the producer's key: the production path keeps it as the peer's claim and hands it to
    // the node (the case `server_controllers` covers without the key).
    let tip = ours.last().unwrap();
    let second = signed_block(
        &identity(),
        9,
        *ours[7].id.as_bytes(),
        producer_of(9),
        seed(producer_of(9), 0),
        3,
    );
    assert_eq!(second.header.timestamp / 8, tip.header.timestamp / 8);
    let frozen = post(&ours, &entry(true), &second).await;
    let plain = post(&ours, &entry(false), &second).await;
    let id = *second.id.as_bytes();
    assert_eq!(frozen, ((true, 9), vec![id], vec![id]));
    assert_eq!(frozen, plain);
}
