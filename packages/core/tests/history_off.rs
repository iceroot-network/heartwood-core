//! An ordinary chain can be replayed into independent stores and served unchanged.
//! The same helpers also accept blocks and a stopped database from a previous build.
#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use common::{Net, Scratch};
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_api::{ApiConfig, ApiContext};
use heartwood_blockchain::{BlockProcessor, Node, NodeConfig, NodeParts, QueueLimits, restore};
use heartwood_core::app::{
    announce::Announcements,
    api_views::{ApiStart, NoPeers, ViewParts, context_of},
    chain::block_bytes,
};
use heartwood_crypto::{
    Network,
    blocks::{BuiltBlock, decode_block},
    managers::config::SEALING_HEIGHT,
};
use heartwood_database::{ChainRead, ReaderPool};
use heartwood_kernel::ManualClock;
use heartwood_primitives::SigningContext;
use lifted::{Lifted, Rules};
use serde_json::{Value, json};
use std::{fs, sync::Arc};

fn network_keys() -> Net {
    Net::with_milestones(4, lifted::OTHERS, lifted::milestones_enforced(24))
}

fn fixture() -> Vec<Vec<u8>> {
    let net = network_keys();
    let mut source = Lifted::new(&net);
    let mut blocks = vec![net.genesis.bytes.clone()];
    for i in 1..16 {
        let tx = source.transfer(i, 0, 5_000);
        blocks.push(source.accept(source.next_slot(), &[tx]));
    }
    blocks
}

fn replay(scratch: &Scratch, blocks: &[Vec<u8>]) -> Arc<Net> {
    assert_eq!(SEALING_HEIGHT, None);
    heartwood_primitives::mldsa::selftest::run().unwrap();
    let (genesis, rest) = blocks.split_first().unwrap();
    let block = decode_block(genesis, |_, _| true, true).unwrap();
    let genesis_hash = *block.id.as_bytes();
    let milestones = lifted::milestones_enforced(24);
    let net = Net {
        genesis: BuiltBlock {
            header: block.header,
            id: block.id,
            bytes: genesis.clone(),
        },
        pinned: heartwood_blockchain::PinnedGenesis {
            genesis_hash,
            ceremony_id: common::CEREMONY,
        },
        genesis_scope: common::scope(SigningContext::Ceremony(common::CEREMONY), [0; 32]),
        chain_scope: common::scope(SigningContext::Chain, genesis_hash),
        tx_rules: heartwood_transactions::pool_query::tx_rules(milestones.at(1)),
        milestones,
        validators: vec![],
        others: vec![],
        taken: common::Taken::default(),
    };
    let mut store = scratch.open();
    let mut state = restore(&mut store, &net, &net.pinned, genesis)
        .unwrap()
        .state;
    if state.height() == 1 {
        for bytes in rest {
            let step = net
                .process(&mut state, bytes.clone(), common::LATE)
                .unwrap();
            let mut chunk = store.begin().unwrap();
            chunk
                .write_applied(&step.block, &state, &step.applied)
                .unwrap();
            chunk.commit().unwrap();
        }
    }
    assert_eq!(usize::try_from(state.height()).unwrap(), blocks.len());
    assert_eq!(store.database().seal_cursor().unwrap(), None);
    for (height, bytes) in (1..).zip(blocks) {
        let stored = store.database().block_at(height).unwrap().unwrap();
        assert_eq!(block_bytes(&stored).unwrap(), *bytes);
    }
    Arc::new(net)
}

// Clone an empty base index, including its randomly generated stream epoch.
// Never normalize or mask any byte of either populated file.
fn indexed(scratch: &Scratch, net: &Net, blocks: &[Vec<u8>], seed: &std::path::Path) -> Vec<u8> {
    use heartwood_blockchain::CommitObserver;
    use heartwood_indexer::{ChainPin, Health, Index, IndexerObserver, Ingest};
    use std::sync::Mutex;
    if !seed.exists() {
        drop(Index::open(seed).unwrap());
    }
    let path = scratch.dir.join("indexer/index.sqlite");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::copy(seed, &path).unwrap();
    let mut index = Index::open(&path).unwrap();
    index
        .pin(&ChainPin {
            chain_id: common::CHAIN_ID,
            genesis_hash: net.pinned.genesis_hash,
            ceremony_id: net.pinned.ceremony_id,
        })
        .unwrap();
    let index = Arc::new(Mutex::new(index));
    let mut observer = IndexerObserver::new(
        Arc::clone(&index),
        Ingest::new(Arc::new(net.milestones.clone())),
        net.genesis.bytes.clone(),
        Health::new(),
    );
    let mut state = net.genesis_state();
    observer.restarted(&state);
    for row in blocks.iter().skip(1) {
        let step = net.process(&mut state, row.clone(), common::LATE).unwrap();
        observer.applied(&state, row, &step.applied);
    }
    drop(observer);
    let tip = index.lock().unwrap().tip().unwrap().unwrap();
    assert_eq!(tip.height, state.height());
    assert_eq!(&tip.id, state.tip().id.as_bytes());
    drop(index);
    fs::read(path).unwrap()
}

async fn answers(scratch: &Scratch, net: &Arc<Net>) -> Vec<Vec<u8>> {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let clock = Arc::new(ManualClock::new(130_000));
    let node = Node::spawn(config, NodeParts::new(clock.clone()), BlockProcessor).unwrap();
    let handle = node.handle();
    let readers = Arc::new(ReaderPool::open(&scratch.settings(), 2).unwrap());
    let network = Network::load(
        &json!({
            "name":"devnet","chainId":common::CHAIN_ID,"hrp":"tice",
            "genesisHash":hex::encode(net.pinned.genesis_hash),"epoch":"2026-01-01T00:00:00Z",
            "token":{"symbol":"ROOT","decimals":18},"slip44":1,
            "ports":{"p2p":27668,"api":27669,"indexer":27670}
        })
        .to_string(),
    )
    .unwrap();
    let context: Arc<ApiContext> = context_of(ApiStart {
        config: ApiConfig::new(([127, 0, 0, 1], 0).into()),
        views: ViewParts {
            committed: handle.subscribe(),
            node: handle,
            readers,
            online: Arc::default(),
            max_per_request: 40,
            peers: Arc::new(NoPeers),
            announce: Arc::new(Announcements::new(clock.clone(), 40)),
        },
        network: Arc::new(network),
        milestones: Arc::new(net.milestones.clone()),
        clock,
        software_version: "0.0.0".to_owned(),
        release: None,
    });
    let gateway = Gateway::new(context);
    let mut replies = Vec::new();
    for (path, mut body) in (1..=16)
        .map(|height| ("block", json!({"block_identifier":{"index":height}})))
        .chain([("network/options", json!({})), ("asset/list", json!({}))])
    {
        body["network_identifier"] = json!({"blockchain":"iceroot","network":"devnet"});
        let response = gateway
            .respond(PlainRequest {
                method: "POST".into(),
                target: format!("/api/{path}"),
                headers: vec![("content-type".into(), "application/json".into())],
                body: body.to_string().into_bytes(),
                client: ([127, 0, 0, 1], 4000).into(),
            })
            .await;
        assert_eq!(
            response.status,
            200,
            "{path} {:?}",
            serde_json::from_slice::<Value>(&response.body)
        );
        replies.push(response.body);
    }
    drop(gateway);
    node.stop().unwrap();
    replies
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_history_preserves_store_bytes_peer_blocks_and_answers() {
    let blocks = fixture();
    let first = Scratch::new("off-first");
    let second = Scratch::new("off-second");
    let a = replay(&first, &blocks);
    let b = replay(&second, &blocks);
    assert!(fs::read(first.settings().path).unwrap() == fs::read(second.settings().path).unwrap());
    let seed = first.dir.join("empty.sqlite");
    assert!(indexed(&first, &a, &blocks, &seed) == indexed(&second, &b, &blocks, &seed));
    let expected = answers(&first, &a).await;
    assert!(answers(&second, &b).await == expected);
    assert!(answers(&first, &a).await == expected);
}
