//! `difftest finality proof-real` over the answers of a real relay node: a node of a chain by slot
//! of four seats that enforces finality (the blockchain crate's own, a real store and a real node
//! thread; the route is the relay's, built the way the relay builds its context) answers the proof
//! of every final block from the genesis block, with and without the successor extension. The
//! answers are saved as the fetch of the drill saves them (the bytes the route sent, one file each,
//! and the index of the requests), and the command's judgement of the directory is read back: every
//! answer verifies in Rust and in the reference with the same finalizing height, the one the route
//! named; the answers that are not a proof from the genesis block are refused for what they are.
//!
//! The chain is made by the production block builders and signed with the producers' valid keys; no
//! byte of a block or of an answer is changed. Nothing here is a network: the route is asked in the
//! process.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../../packages/blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../../packages/blockchain/tests/fin4_chain/mod.rs"]
mod fin4_chain;
#[path = "../../../packages/blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{Net, Scratch};
use fin4_chain::changes_chain;
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_api::{ApiConfig, ApiContext};
use heartwood_blockchain::finality_proof::proof_params;
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_crypto::Network;
use heartwood_database::ReaderPool;
use heartwood_difftest::lockstep::proof_real::{Facts, judge_dir, trust_of};
use heartwood_finality::proof::TrustedPoint;
use heartwood_kernel::ManualClock;
use lifted::Rules;
use serde_json::{Value, json};

const NETWORK: &str = "devnet";

struct Served {
    node: Node,
    handle: NodeHandle,
    context: Arc<ApiContext>,
    gateway: Gateway,
    _scratch: Scratch,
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
    fn start(net: &Arc<Net>, name: &str) -> Served {
        let scratch = Scratch::new(name);
        let config = NodeConfig {
            rules: Rules(Arc::clone(net)),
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
        let context = context_of(ApiStart {
            config: ApiConfig::new(([127, 0, 0, 1], 0).into()),
            views: ViewParts {
                committed: handle.subscribe(),
                node: handle.clone(),
                readers,
                online: Arc::default(),
                max_per_request: 40,
                peers: Arc::new(NoPeers),
                announce: Arc::new(Announcements::new(clock.clone(), 40)),
            },
            network: Arc::new(network()),
            milestones: Arc::new(net.milestones.clone()),
            clock,
            software_version: "0.0.0".to_owned(),
        });
        Served {
            gateway: Gateway::new(Arc::clone(&context)),
            context,
            node,
            handle,
            _scratch: scratch,
        }
    }

    async fn feed(&self, bytes: &[u8]) {
        let height = self.handle.status().expect("a status").height + 1;
        self.handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.to_vec(),
                },
                false,
            )
            .expect("queued");
        for _ in 0..6_000 {
            if self.handle.status().expect("a status").height >= height {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(self.handle.status().expect("a status").height, height);
    }

    fn stop(self) {
        drop((self.gateway, self.context));
        self.node.stop().expect("a clean stop");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The status and the bytes of the route's answer for `target` from `trusted`.
async fn ask(gateway: &Gateway, target: Value, trusted: Value, successor: bool) -> (u16, Vec<u8>) {
    let body = json!({
        "network_identifier": { "blockchain": "iceroot", "network": NETWORK },
        "block_identifier": target,
        "trusted_block_identifier": trusted,
        "successor": successor,
    });
    let request = PlainRequest {
        method: "POST".into(),
        target: "/api/finality/proof".into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
        client: SocketAddr::from(([203, 0, 113, 7], 4000)),
    };
    let response = gateway.respond(request).await;
    (response.status, response.body.to_vec())
}

async fn id_at(served: &Served, height: u32) -> [u8; 32] {
    let chain = Arc::clone(&served.context.chain);
    (chain.block_at(height).await)
        .expect("a read")
        .expect("a block")
        .block
        .id
}

/// One entry of the fetch's index, as the drill's fetch writes it.
fn entry(file: &str, height: u32, hop: u32, status: u16) -> Value {
    json!({ "file": file, "node": 1, "height": height, "hop": hop, "status": status,
        "bytes": 0, "sha256": "", "final": null, "complete": null, "error": null,
        "finalized_height": null })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_answer_a_relay_served_verifies_in_rust_and_in_the_reference() {
    let net = Arc::new(lifted::net_enforced(1));
    let blocks = changes_chain(&net, 60);
    let served = Served::start(&net, "fin-proof-real");
    for bytes in &blocks {
        served.feed(bytes).await;
    }
    let committed = served.handle.committed();
    let finalized = committed.finality.expect("a tally").finalized_height;
    let tip = committed.tip.height;
    assert!(finalized > 20 && finalized < tip, "{finalized} of {tip}");
    let params = proof_params(&net.milestones).expect("an enforcing chain");
    let chain = net.chain_scope.chain;
    let point = TrustedPoint::genesis(&net.genesis.bytes, &chain, &params).expect("a point");
    let facts = Facts {
        chain,
        params,
        point: point.clone(),
    };
    let genesis = json!({ "index": 1, "hash": hex(&id_at(&served, 1).await) });

    // the run directory of a fetch
    let run = Scratch::new("fin-proof-real-run");
    let proofs = run.dir.join("evidence/proofs");
    std::fs::create_dir_all(&proofs).expect("a directory");
    let save = |file: &str, bytes: &[u8]| std::fs::write(proofs.join(file), bytes).expect("a file");
    let mut entries = Vec::new();
    let mut extended = 0;
    for height in 2..=finalized {
        for (suffix, successor) in [("", false), ("-successor", true)] {
            let (status, bytes) = ask(
                &served.gateway,
                json!({ "index": height }),
                genesis.clone(),
                successor,
            )
            .await;
            assert_eq!(status, 200, "{height}");
            let answer: Value = serde_json::from_slice(&bytes).expect("JSON");
            extended += usize::from(answer["successor"] == json!(true));
            let file = format!("h{height:06}-node1{suffix}.json");
            save(&file, &bytes);
            entries.push(entry(&file, height, 0, status));
        }
    }
    assert!(extended > 0, "some answers are extended");
    let good = entries.len();

    // an answer above the finalized height: final false and no proof
    let (status, bytes) = ask(
        &served.gateway,
        json!({ "index": finalized + 1 }),
        genesis.clone(),
        false,
    )
    .await;
    save("above.json", &bytes);
    entries.push(entry("above.json", finalized + 1, 0, status));
    // an answer from a trusted block that is not the genesis block: legal, and not judged from it
    let (status, bytes) = ask(
        &served.gateway,
        json!({ "index": 10 }),
        json!({ "index": 2, "hash": hex(&id_at(&served, 2).await) }),
        false,
    )
    .await;
    assert_eq!(status, 200);
    save("later-trusted.json", &bytes);
    entries.push(entry("later-trusted.json", 10, 0, status));
    // an answer the fetch took as a later hop of a request
    save(
        "hop.json",
        &std::fs::read(proofs.join("h000005-node1.json")).expect("a file"),
    );
    entries.push(entry("hop.json", 5, 1, 200));
    // a file the fetch could not make into JSON
    save("broken.json", b"unavailable");
    entries.push(entry("broken.json", 6, 0, 503));
    std::fs::write(
        proofs.join("index.json"),
        json!({ "format": "heartwood-proofs-index/1", "node": 1, "entries": entries }).to_string(),
    )
    .expect("the index");

    let rows = tokio::task::block_in_place(|| judge_dir(&facts, &proofs)).expect("judged");
    assert_eq!(rows.len(), good + 4);
    for row in &rows[..good] {
        let at = format!("{row}");
        assert_eq!(row["rust"], "ok", "{at}");
        assert_eq!(row["reference"], "ok", "{at}");
        assert!(row["finalizing_height"].as_u64().is_some(), "{at}");
        assert_eq!(
            row["finalizing_height"], row["reference_finalizing_height"],
            "{at}"
        );
        assert_eq!(
            row["finalizing_height"], row["route_finalizing_height"],
            "{at}"
        );
    }
    let named = |at: usize| {
        (
            rows[good + at]["rust"].clone(),
            rows[good + at]["reference"].clone(),
        )
    };
    assert_eq!(named(0), (json!("no_proof"), json!("no_proof")));
    assert_eq!(named(1), (json!("trust_mismatch"), json!("trust_mismatch")));
    assert_eq!(
        named(2),
        (
            json!("trusted_not_derivable"),
            json!("trusted_not_derivable")
        )
    );
    assert_eq!(named(3), (json!("not_json"), json!("not_json")));

    // the trusted point of the reference's input is the genesis point's
    assert_eq!(trust_of(&point)["height"], 1);
    served.stop();
}

#[test]
fn a_directory_without_crypto_files_is_not_judged() {
    let run = Scratch::new("fin-proof-real-none");
    std::fs::create_dir_all(&run.dir).expect("a directory");
    let error = heartwood_difftest::lockstep::proof_real::facts_of("devnet", &run.dir)
        .err()
        .expect("refused");
    assert!(error.contains("network.json"), "{error}");
}
