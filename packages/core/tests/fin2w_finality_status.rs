//! The route `/finality/status` over a real node: the figures of the tally in the node's state
//! and the counters of the shadow recorder, served in shadow mode.
//!
//! The node is the blockchain crate's own (a real store and a real node thread taking blocks from
//! the processor); the route is the relay's, built the way the relay builds its context
//! (`context_of`). The chains are made by the production builders and signed with valid keys: a
//! chain by slot whose milestone lifts the finality fields, one block of which carries a prevoted
//! height lower than the expected one (a plain value in the header the builder encodes, which the
//! rules accept before finality is enforced), and a chain whose milestones do not set the key. No
//! byte of a block is changed after it was made.
//!
//! The figures the route serves are compared with the tally of the builder's own state (which took
//! the same blocks through the same processor) and with the committed view and the recorder of the
//! node; the answers of the other routes are compared with those of a context whose chain view
//! offers no finality source (the seam's default, which is how the routes answered before the
//! override), byte by byte.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{Limits, Net, Scratch};
use heartwood_api::ApiConfig;
use heartwood_api::ApiContext;
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_api::views::{BoxFuture, ChainView, Read as ViewRead};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
    ShadowCounters,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_crypto::Network;
use heartwood_database::{ReaderPool, StoredBlock};
use heartwood_kernel::ManualClock;
use heartwood_state::State;
use heartwood_state::machine::Tip;
use heartwood_state::round_state::RoundState;
use heartwood_state::validators::ValidatorSet;
use lifted::{Lifted, Rules, SetHash};
use serde_json::{Value, json};

const NETWORK: &str = "devnet";

/// A node on a store of its own, and the relay's API over it.
struct Served {
    node: Node,
    handle: NodeHandle,
    gateway: Gateway,
    /// The same context with a chain view that supplies no finality source.
    base: Gateway,
    _scratch: Scratch,
}

/// A chain view that is another one in every answer but the finality source.
struct WithoutSource(Arc<dyn ChainView>);

impl ChainView for WithoutSource {
    fn tip(&self) -> Tip {
        self.0.tip()
    }
    fn round(&self) -> RoundState {
        self.0.round()
    }
    fn validators(&self) -> Arc<ValidatorSet> {
        self.0.validators()
    }
    fn block_at(&self, height: u32) -> BoxFuture<'_, ViewRead<Option<Arc<StoredBlock>>>> {
        self.0.block_at(height)
    }
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, ViewRead<Option<Arc<StoredBlock>>>> {
        self.0.block_by_id(id)
    }
}

fn network() -> Network {
    Network::load(
        r#"{"name": "devnet", "chainId": 27668, "hrp": "tice", "genesisHash": null,
        "epoch": "2026-01-01T00:00:00Z", "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1, "ports": {"p2p": 27668, "api": 27669, "indexer": 27670}}"#,
    )
    .expect("a network")
}

impl Served {
    fn start(net: &Arc<Net>, name: &str, rules: Rules) -> Served {
        let scratch = Scratch::new(name);
        let config = NodeConfig {
            rules,
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 1 << 20,
        };
        let clock = Arc::new(ManualClock::new(10_000_000));
        let node = Node::spawn(config, NodeParts::new(clock.clone()), BlockProcessor)
            .expect("the node starts");
        let handle = node.handle();
        let readers = Arc::new(ReaderPool::open(&scratch.settings(), 2).expect("readers"));
        let start = |chain_without_source: bool| {
            let context = context_of(ApiStart {
                config: ApiConfig::new(([127, 0, 0, 1], 0).into()),
                views: ViewParts {
                    committed: handle.subscribe(),
                    node: handle.clone(),
                    readers: Arc::clone(&readers),
                    online: Arc::default(),
                    max_per_request: 40,
                    peers: Arc::new(NoPeers),
                    announce: Arc::new(Announcements::new(clock.clone(), 40)),
                },
                network: Arc::new(network()),
                milestones: Arc::new(net.milestones.clone()),
                clock: clock.clone(),
                software_version: "0.0.0".to_owned(),
            });
            if !chain_without_source {
                return Gateway::new(context);
            }
            Gateway::new(Arc::new(ApiContext {
                chain: Arc::new(WithoutSource(Arc::clone(&context.chain))),
                config: context.config.clone(),
                network: Arc::clone(&context.network),
                milestones: Arc::clone(&context.milestones),
                software_version: context.software_version.clone(),
                state: Arc::clone(&context.state),
                pool: Arc::clone(&context.pool),
                submitter: Arc::clone(&context.submitter),
                peers: Arc::clone(&context.peers),
                clock: Arc::clone(&context.clock),
            }))
        };
        Served {
            gateway: start(false),
            base: start(true),
            node,
            handle,
            _scratch: scratch,
        }
    }

    /// Give the node `blocks`, one at a time, and wait until each is the tip.
    async fn feed(&self, blocks: &[Vec<u8>]) {
        let mut height = self.handle.status().expect("a status").height;
        for bytes in blocks {
            self.handle
                .handle_incoming_block(
                    IncomingBlock {
                        bytes: bytes.clone(),
                    },
                    false,
                )
                .expect("queued");
            height += 1;
            for _ in 0..6_000 {
                if self.handle.status().expect("a status").height >= height {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(self.handle.status().expect("a status").height, height);
        }
    }

    fn stop(self) {
        drop((self.gateway, self.base));
        self.node.stop().expect("a clean stop");
    }
}

fn request(path: &str, body: &Value) -> PlainRequest {
    PlainRequest {
        method: "POST".into(),
        target: format!("/api{path}"),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
        client: SocketAddr::from(([203, 0, 113, 7], 4000)),
    }
}

fn identified() -> Value {
    json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } })
}

/// The status and the body of `path` over `gateway`.
async fn ask(gateway: &Gateway, path: &str) -> (u16, Vec<u8>) {
    let response = gateway.respond(request(path, &identified())).await;
    (response.status, response.body)
}

async fn status_of(served: &Served) -> (u16, Value) {
    let (status, body) = ask(&served.gateway, "/finality/status").await;
    (
        status,
        serde_json::from_slice(&body).expect("a JSON answer"),
    )
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The route's `fields_from` member and the lift height it names.
fn fields_of(body: &Value) -> (Value, Value) {
    (
        body["fields_from"].clone(),
        body["fields_from_height"].clone(),
    )
}

/// The five counters as the route names them.
fn counters_json(counters: ShadowCounters) -> Value {
    json!({
        "tip_below_finalized": counters.tip_below_finalized,
        "prevote_unexpected": counters.prevote_unexpected,
        "contradicting_pairs": counters.contradicting_pairs,
        "branch_verdict_differs": counters.branch_verdict_differs,
        "previous_forged_below_latest": counters.previous_forged_below_latest,
    })
}

/// What the route must say about a lifted chain whose builder's state is `state` and whose node
/// holds the counters `counters`.
fn expected_figures(state: &State, counters: ShadowCounters) -> Value {
    let tally = state.tally().expect("a tally");
    let tip = state.tip();
    json!({
        "block_identifier": { "index": tip.height, "hash": hex(tip.id.as_bytes()) },
        "mode": "shadow",
        "finalized_height": tally.finalized_height(),
        "expected_max_height_prevoted": tally.expected_max_height_prevoted(),
        "anchor": tally.anchor(),
        "window_lag": tip.height - tally.finalized_height(),
        "fields_from": tip.height > 1,
        "fields_from_height": 1,
        "counters": counters_json(counters),
    })
}

/// The answer without its timestamp (the stamp holds the tip's own).
fn without_timestamp(mut answer: Value) -> Value {
    answer
        .as_object_mut()
        .expect("an object")
        .remove("timestamp");
    answer
}

/// Frozen answers: the same bytes with and without the override of the chain view.
async fn frozen_answers_are_unchanged(served: &Served) {
    for path in [
        "/network/status",
        "/network/options",
        "/network/configuration",
        "/network/fees",
        "/round/validators",
        "/validator/list",
    ] {
        let with = ask(&served.gateway, path).await;
        let base = ask(&served.base, path).await;
        assert_eq!(with.0, base.0, "{path}");
        assert_eq!(
            String::from_utf8_lossy(&with.1),
            String::from_utf8_lossy(&base.1),
            "{path}"
        );
    }
    // The route itself is what the override adds: the seam's default answers `unavailable`.
    let (status, body) = ask(&served.base, "/finality/status").await;
    assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_lifted_chain_the_route_answers_the_tally_and_the_recorder_s_zeros() {
    let net = Arc::new(lifted::net());
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin2w-honest", Rules(Arc::clone(&net)));

    // At the genesis block the tally is anchored: the figures are the anchor's, the lag zero.
    let (status, body) = status_of(&served).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["mode"], "shadow");
    assert_eq!(body["block_identifier"]["index"], 1);
    assert_eq!(body["finalized_height"], 1);
    assert_eq!(body["anchor"], 1);
    assert_eq!(body["window_lag"], 0);
    assert_eq!(
        body["expected_max_height_prevoted"],
        chain
            .state
            .tally()
            .expect("a tally")
            .expected_max_height_prevoted()
    );
    // The genesis block is never judged by the lift.
    assert_eq!(body["fields_from"], false);
    assert_eq!(body["fields_from_height"], 1);
    let genesis_counters = served
        .handle
        .shadow_reader()
        .expect("a recorder")
        .counters();
    assert_eq!(genesis_counters, ShadowCounters::default());
    assert_eq!(body["counters"], counters_json(genesis_counters));

    let mut blocks = Vec::new();
    for slot in 1..=9 {
        blocks.push(chain.accept(slot, &[]));
    }
    served.feed(&blocks).await;
    assert!(
        chain.state.tally().expect("a tally").finalized_height() > 1,
        "the chain finalizes part of itself"
    );

    let (status, body) = status_of(&served).await;
    assert_eq!(status, 200, "{body}");
    let counters = served
        .handle
        .shadow_reader()
        .expect("a recorder")
        .counters();
    assert_eq!(
        counters,
        ShadowCounters::default(),
        "an honest chain counts nothing"
    );
    // The stamp's time is the tip's own: a number; the other members are compared whole.
    assert!(body["timestamp"].is_u64(), "{body}");
    let expected = without_timestamp(expected_figures(&chain.state, counters));
    let seen = without_timestamp(body.clone());
    assert_eq!(seen, expected);
    // The committed view holds the same figures.
    let committed = served.handle.committed();
    let facts = committed.finality.expect("the facts of the tip");
    assert_eq!(body["finalized_height"], facts.finalized_height);
    assert_eq!(
        body["expected_max_height_prevoted"],
        facts.expected_max_height_prevoted
    );
    for counter in [
        "tip_below_finalized",
        "prevote_unexpected",
        "contradicting_pairs",
        "branch_verdict_differs",
        "previous_forged_below_latest",
    ] {
        assert_eq!(body["counters"][counter], 0, "{counter}");
    }

    frozen_answers_are_unchanged(&served).await;
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_with_a_low_prevoted_height_is_counted_once_and_the_route_says_so() {
    let net = Arc::new(lifted::net());
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin2w-low", Rules(Arc::clone(&net)));
    let mut blocks = Vec::new();
    for slot in 1..=3 {
        blocks.push(chain.accept(slot, &[]));
    }
    // The block at height 5 carries one less than the expected prevoted height (2): a plain value
    // in the header, accepted by the rules before finality is enforced.
    let low = chain.forge_with(4, &[], SetHash::Round, |expected| expected - 1);
    chain
        .apply(low.clone())
        .expect("the rules accept the block");
    blocks.push(low);
    for slot in 5..=7 {
        blocks.push(chain.accept(slot, &[]));
    }
    served.feed(&blocks).await;

    let (status, body) = status_of(&served).await;
    assert_eq!(status, 200, "{body}");
    let counters = served
        .handle
        .shadow_reader()
        .expect("a recorder")
        .counters();
    assert_eq!(
        counters,
        ShadowCounters {
            prevote_unexpected: 1,
            ..ShadowCounters::default()
        }
    );
    assert_eq!(
        body["counters"],
        counters_json(ShadowCounters {
            prevote_unexpected: 1,
            ..ShadowCounters::default()
        })
    );
    assert_eq!(body["counters"]["prevote_unexpected"], 1);
    assert_eq!(
        without_timestamp(body),
        without_timestamp(expected_figures(&chain.state, counters))
    );
    frozen_answers_are_unchanged(&served).await;
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chain_without_the_key_answers_unavailable_and_changes_no_other_answer() {
    let net = Arc::new(Net::new(3, 4, Limits::default()));
    let mut state = net.genesis_state();
    let blocks = net.grow(&mut state, 4);
    let served = Served::start(&net, "fin2w-plain", Rules(Arc::clone(&net)));
    served.feed(&blocks).await;

    assert!(state.tally().is_none(), "the chain keeps no tally");
    assert!(served.handle.committed().finality.is_none());
    assert!(served.handle.shadow_reader().is_none(), "no recorder runs");
    let (status, body) = status_of(&served).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["message"], "unavailable");
    assert_eq!(body["retriable"], true);
    frozen_answers_are_unchanged(&served).await;
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_figures_follow_the_tip_as_the_chain_grows() {
    let net = Arc::new(lifted::net());
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin2w-grow", Rules(Arc::clone(&net)));
    let mut last_finalized = 1;
    for slot in 1..=8 {
        served.feed(&[chain.accept(slot, &[])]).await;
        let (status, body) = status_of(&served).await;
        assert_eq!(status, 200, "{body}");
        let tally = chain.state.tally().expect("a tally");
        assert_eq!(body["block_identifier"]["index"], chain.state.height());
        assert_eq!(body["finalized_height"], tally.finalized_height());
        assert_eq!(
            body["expected_max_height_prevoted"],
            tally.expected_max_height_prevoted()
        );
        assert_eq!(
            body["window_lag"],
            chain.state.height() - tally.finalized_height()
        );
        let counters = served
            .handle
            .shadow_reader()
            .expect("a recorder")
            .counters();
        assert_eq!(body["counters"], counters_json(counters));
        assert!(
            tally.finalized_height() >= last_finalized,
            "never decreases"
        );
        last_finalized = tally.finalized_height();
    }
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fields_are_off_at_the_genesis_block_and_on_from_the_next_block_of_a_keyed_chain() {
    let net = Arc::new(lifted::net());
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin2x-fields", Rules(Arc::clone(&net)));

    let (status, body) = status_of(&served).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["block_identifier"]["index"], 1);
    assert_eq!(fields_of(&body), (json!(false), json!(1)));

    served.feed(&[chain.accept(1, &[])]).await;
    let (status, body) = status_of(&served).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["block_identifier"]["index"], 2);
    assert_eq!(fields_of(&body), (json!(true), json!(1)));
    served.stop();
}
