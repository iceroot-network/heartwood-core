//! The route corpus of the node API against the views of `heartwood-core` over a real node.
//!
//! Each stored chain of the corpus is handed, block by block, to a node thread with a store in a
//! temporary directory (the blocks go through the block processor and are committed as a relay
//! commits them); the API's views read that node as a relay's API does: the committed view the
//! node thread publishes, the read-only readers of the store, the pool through the node thread.
//! Every case of `tools/difftest/api-corpus-v2/<chain>.jsonl` is then called through the API's
//! in-process gateway and judged against the answer of the Python reference, exactly as
//! `api_v2_corpus` judges the harness's own views. No socket is opened; the only files are the
//! store and the pool's storage in the temporary directory.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_api::{ApiConfig, RateLimitConfig};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeError, NodeParts, QueueLimits,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_crypto::Milestones;
use heartwood_database::{ReaderPool, Settings};
use heartwood_difftest::id_vectors;
use heartwood_difftest::subjects::api_v2::{CHAINS, CorpusFile, default_dir, judge};
use heartwood_difftest::subjects::api_v2_served::{HarnessValues, StoredChain};
use heartwood_kernel::Clock;
use heartwood_pool::{Options as PoolOptions, Pool, ValidatorVersions};
use heartwood_primitives::Hrp;
use serde_json::Value;

/// A clock far past every slot of a stored chain: no block is early.
struct FarClock {
    epoch: u32,
}

impl Clock for FarClock {
    fn now_ms(&self) -> i64 {
        (i64::from(self.epoch) + 3_000_000_000) * 1_000
    }
}

/// A clock that stands still (the rate limit's, which the corpus turns off).
struct StillClock;

impl Clock for StillClock {
    fn now_ms(&self) -> i64 {
        1_000_000
    }
}

/// The temporary directory of a test, removed when it is dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A node that holds a stored chain, and the API's context over it.
struct Served {
    gateway: Gateway,
    node: Node,
    tip: (u32, [u8; 32]),
    _scratch: Scratch,
}

impl Served {
    async fn start(name: &str, values: &HarnessValues) -> Served {
        let chain = StoredChain::read(&id_vectors::default_dir(), name).expect("the stored chain");
        let scratch = Scratch(
            std::env::temp_dir().join(format!("heartwood-api-core-{name}-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&scratch.0);
        let settings = Settings::in_data_dir(&scratch.0);
        let network = Arc::new(chain.network().expect("the network"));
        let milestones = Arc::new(
            Milestones::load(&chain.milestone_text, Hrp::Tice).expect("the milestone file"),
        );
        let online = Arc::new(Mutex::new(ValidatorVersions::from_entries(
            values.attestations.values().cloned(),
        )));
        let pool = Pool::open(PoolOptions::defaults(&scratch.0, 2), None).expect("a pool");
        let mut parts = NodeParts::new(Arc::new(FarClock { epoch: chain.epoch }));
        parts.pool = Some(Box::new(pool));
        parts.online = Arc::clone(&online);
        let node = Node::spawn(
            NodeConfig {
                rules: chain.rules,
                pinned: chain.pinned,
                genesis_bytes: chain.genesis_bytes,
                settings: settings.clone(),
                epoch_seconds: i64::from(chain.epoch),
                limits: QueueLimits::default(),
                journal_budget: heartwood_state::journal::JOURNAL_BYTES,
            },
            parts,
            BlockProcessor,
        )
        .expect("a node");
        let handle = node.handle();
        for bytes in chain.blocks.iter().cloned() {
            let mut block = Some(IncomingBlock { bytes });
            while let Some(next) = block.take() {
                match handle.handle_incoming_block(next.clone(), false) {
                    Ok(()) => {}
                    Err(NodeError::Busy(_)) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        block = Some(next);
                    }
                    Err(error) => panic!("the node refuses a block: {error}"),
                }
            }
        }
        let height = u32::try_from(chain.blocks.len() + 1).expect("a height");
        let mut committed = handle.subscribe();
        tokio::time::timeout(
            Duration::from_secs(300),
            committed.wait_for(|view| view.tip.height >= height),
        )
        .await
        .unwrap_or_else(|_| panic!("{name}: the node did not reach height {height}"))
        .expect("the node runs");
        let mut queue = handle.queue_status();
        queue
            .wait_for(|status| status.queued == 0 && !status.running)
            .await
            .expect("the queue settles");
        let tip = handle.committed().tip;
        let mut config = ApiConfig::new("127.0.0.1:0".parse().expect("an address"));
        config.rate_limit = RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        };
        let context = context_of(ApiStart {
            config,
            views: ViewParts {
                committed: handle.subscribe(),
                node: handle.clone(),
                readers: Arc::new(ReaderPool::open(&settings, 4).expect("readers")),
                online,
                max_per_request: 40,
                peers: Arc::new(NoPeers),
                announce: Arc::new(Announcements::new(Arc::new(StillClock), 40)),
            },
            network,
            milestones,
            clock: Arc::new(StillClock),
            software_version: values.software_version.clone(),
        });
        Served {
            gateway: Gateway::new(context),
            node,
            tip: (tip.height, *tip.id.as_bytes()),
            _scratch: scratch,
        }
    }

    /// Stop the node thread, the way a relay stops it.
    fn finish(self) {
        let Served { node, .. } = self;
        node.stop().expect("a clean stop");
    }
}

/// Run every case of `chain` and answer the number of cases and the differences.
async fn run_chain(chain: &str) -> (usize, Vec<String>) {
    let corpus = CorpusFile::load(&default_dir(), chain).expect("the corpus file");
    let values = HarnessValues::from_meta(corpus.meta.get("harness").expect("a harness"))
        .expect("the harness values");
    let served = Served::start(chain, &values).await;
    // the meta line names the tip the reference replayed
    assert_eq!(
        u64::from(served.tip.0),
        corpus.meta["tip"].as_u64().expect("a tip height"),
        "{chain}: the node's height"
    );
    assert_eq!(
        heartwood_primitives::hex::encode(&served.tip.1),
        corpus.meta["tip_id"].as_str().expect("a tip id"),
        "{chain}: the node's tip"
    );
    let client: SocketAddr = ([127, 0, 0, 1], 0).into();
    let mut differences = Vec::new();
    for case in &corpus.cases {
        let mut headers = Vec::new();
        let body = match &case.request {
            Some(request) => {
                headers.push(("content-type".to_string(), "application/json".to_string()));
                request.to_string().into_bytes()
            }
            None => Vec::new(),
        };
        let response = served
            .gateway
            .respond(PlainRequest {
                method: case.method.clone(),
                target: case.path.clone(),
                headers,
                body,
                client,
            })
            .await;
        let answer: Value = match serde_json::from_slice(&response.body) {
            Ok(value) => value,
            Err(error) => {
                differences.push(format!("{}: the answer is not JSON ({error})", case.id));
                continue;
            }
        };
        if let Some(mismatch) = judge(case, response.status, &answer) {
            differences.push(mismatch.to_string());
        }
    }
    let count = corpus.cases.len();
    served.finish();
    (count, differences)
}

async fn assert_chain(chain: &str) {
    let (count, differences) = run_chain(chain).await;
    assert!(count > 100, "{chain}: only {count} cases");
    assert!(
        differences.is_empty(),
        "{chain}: {} of {count} cases differ from the reference; the first {}:\n{}",
        differences.len(),
        differences.len().min(25),
        differences
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tour_chain_answers_as_the_reference_does_from_a_real_node() {
    assert_chain("tour").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_devnet_53_chain_answers_as_the_reference_does_from_a_real_node() {
    assert_chain("devnet-53").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_donations_chain_answers_as_the_reference_does_from_a_real_node() {
    assert_chain("donations").await;
}

#[test]
fn the_corpus_lists_the_three_stored_chains_the_node_serves() {
    assert_eq!(CHAINS, ["tour", "devnet-53", "donations"]);
}
