//! The indexer's finality history against the relay's figures on one chain that enforces finality
//! (`api.md` 4.17, 4.22, 4.24 to 4.26; `indexer.md` 2.17, 2.18 and 4): at every height, the round
//! the indexer saved for the tip's round is the relay's election check of that round (its number,
//! sequence, check and change) with the relay's seats, ranks and weights; the penalty the indexer
//! saved for an evidence is the one the relay answers (its transaction, block and kind, and while
//! the validator is jailed its bounds); and the indexer has sent `block.finalized` for exactly the
//! heights up to the relay's finalized height.
//!
//! One chain is made by the production builders and signed with valid keys: a validator registers
//! and is voted into the seats, and a seated validator double-signs legally (two blocks of its own
//! for one slot, each signed once with its key in force; the first is applied, the second never)
//! so that the next producer carries the `EVIDENCE` of the two headers, built by the production
//! builder. The relay serves a real node fed with the blocks; the indexer's observer reads a second
//! processor's state and the same bytes, as on the node thread. Nothing is altered.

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
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{LATE, Net, Scratch};
use heartwood_api::ApiConfig;
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_blockchain::{
    BlockProcessor, CommitObserver, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts,
    QueueLimits,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_crypto::Network;
use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_database::ReaderPool;
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::{Context, Request, respond};
use heartwood_indexer::sse::{EventReader, Kind};
use heartwood_indexer::{ChainPin, Health, IndexerObserver, Ingest};
use heartwood_kernel::ManualClock;
use heartwood_primitives::{Address, Hrp};
use heartwood_state::State;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, Rules, SEATS, SetHash};
use serde_json::{Value, json};

const NETWORK: &str = "iceroot-devnet";

/// The jail keys of a short test: a jail of two election checks and a withheld period of four
/// rounds.
const SHORT_JAIL: &str = r#""finality.jailElectionChecks": 2, "finality.withheldRounds": 4,"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text(address: &Address) -> String {
    address.to_text(Hrp::Tice)
}

fn network(net: &Net) -> Network {
    let chain = &net.chain_scope.chain;
    Network::load(
        &json!({
            "name": NETWORK, "chainId": chain.chain_id, "hrp": "tice",
            "genesisHash": hex(&net.pinned.genesis_hash), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .expect("the network")
}

/// The body of a request to the network of the test with the members of `extra`.
fn body(extra: &Value) -> Value {
    let mut body = json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } });
    for (member, value) in extra.as_object().expect("an object") {
        body[member] = value.clone();
    }
    body
}

/// A node on a store of its own and the relay's API over it.
struct Relay {
    node: Node,
    handle: NodeHandle,
    gateway: Gateway,
    _scratch: Scratch,
}

impl Relay {
    fn start(net: &Arc<Net>) -> Relay {
        let scratch = Scratch::new("fin39-relay-indexer");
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
            network: Arc::new(network(net)),
            milestones: Arc::new(net.milestones.clone()),
            clock,
            software_version: "0.0.0".to_owned(),
        });
        Relay {
            node,
            handle,
            gateway: Gateway::new(context),
            _scratch: scratch,
        }
    }

    /// Give the node `bytes` and wait until it is the tip.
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

    async fn ask(&self, path: &str, extra: &Value) -> Value {
        let request = PlainRequest {
            method: "POST".into(),
            target: format!("/api{path}"),
            headers: vec![("content-type".into(), "application/json".into())],
            body: body(extra).to_string().into_bytes(),
            client: SocketAddr::from(([203, 0, 113, 7], 4000)),
        };
        let response = self.gateway.respond(request).await;
        let answer: Value = serde_json::from_slice(&response.body).expect("a JSON answer");
        assert_eq!(response.status, 200, "relay {path}: {answer}");
        answer
    }

    fn stop(self) {
        drop(self.gateway);
        self.node.stop().expect("a clean stop");
    }
}

/// An index of its own following the chain, and the indexer's routes over it.
struct Indexer {
    dir: PathBuf,
    file: PathBuf,
    observer: IndexerObserver,
    health: Health,
    context: Context,
}

impl Drop for Indexer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Indexer {
    fn new(net: &Net) -> Indexer {
        let dir = std::env::temp_dir().join(format!(
            "heartwood-fin39-relay-indexer-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let file = dir.join("index.sqlite");
        let chain = &net.chain_scope.chain;
        let pin = ChainPin {
            chain_id: chain.chain_id,
            genesis_hash: net.pinned.genesis_hash,
            ceremony_id: net.pinned.ceremony_id,
        };
        let index = heartwood_indexer::follower::open(&file, &pin).expect("an index");
        let health = Health::new();
        let milestones = Arc::new(net.milestones.clone());
        let mut observer = IndexerObserver::new(
            index,
            Ingest::new(Arc::clone(&milestones)),
            net.genesis.bytes.clone(),
            health.clone(),
        );
        observer.restarted(&net.genesis_state());
        let context = Context {
            network: Arc::new(network(net)),
            milestones,
            software_version: "0.1.0".into(),
            reader: Reader::open(&file, 2).expect("a reader"),
            wake: None,
        };
        Indexer {
            dir,
            file,
            observer,
            health,
            context,
        }
    }

    fn ask(&self, path: &str, extra: &Value) -> Value {
        let bytes = serde_json::to_vec(&body(extra)).expect("a body");
        let reply = respond(
            &self.context,
            Request {
                path,
                method: "POST",
                content_type: Some("application/json"),
                body: &bytes,
            },
        );
        assert_eq!(reply.status, 200, "indexer {path}: {}", reply.body);
        reply.body
    }

    fn finalized_heights(&self) -> Vec<u32> {
        EventReader::open(&self.file)
            .expect("a reader")
            .after(0, 10_000)
            .expect("the events")
            .into_iter()
            .filter(|event| event.kind == Kind::BlockFinalized)
            .map(|event| event.height)
            .collect()
    }
}

/// The chain, the second processor's state, the relay and the indexer, taking the same blocks.
struct Both<'a> {
    net: &'a Net,
    chain: Lifted<'a>,
    node: State,
    relay: Relay,
    indexer: Indexer,
}

impl Both<'_> {
    async fn take(&mut self, bytes: Vec<u8>) {
        self.chain.apply(bytes.clone()).expect("an accepted block");
        let processed = (self.net)
            .process(&mut self.node, bytes.clone(), LATE)
            .expect("the second processor");
        self.indexer
            .observer
            .applied(&self.node, &bytes, &processed.applied);
        assert_eq!(self.indexer.health.failure(), None, "the indexer stopped");
        self.relay.feed(&bytes).await;
    }

    async fn accept(&mut self, slot: u32, txs: &[Transaction<Operation>]) {
        let bytes = self.chain.forge(slot, txs, SetHash::Round);
        self.take(bytes).await;
    }

    /// The figures of the relay and of the indexer at this height, compared.
    async fn compare(&self, accused: &Address) {
        let height = self.node.height();
        // The finalized events against the relay's finalized height.
        let status = self.relay.ask("/network/status", &json!({})).await;
        let finalized = status["metadata"]["finalized_height"]
            .as_u64()
            .expect("a finalized height");
        let expected: Vec<u32> = (1..=u32::try_from(finalized).expect("a height")).collect();
        assert_eq!(self.indexer.finalized_heights(), expected, "at {height}");
        // The round of the tip.
        let election = self.relay.ask("/finality/election", &json!({})).await;
        let rounds = self.indexer.ask("/finality/rounds", &json!({ "limit": 1 }));
        let saved = &rounds["rounds"][0];
        assert_eq!(saved["round"], election["round"], "at {height}");
        assert_eq!(saved["sequence"], election["sequence"], "at {height}");
        assert_eq!(saved["checked"], election["checked"], "at {height}");
        assert_eq!(saved["change"], election["change"], "at {height}");
        let seats = self.relay.ask("/round/validators", &json!({})).await;
        let seats: Vec<Value> = (seats["validators"].as_array().expect("a list").iter())
            .map(|seat| {
                json!({
                    "address": seat["address"],
                    "seated_rank": seat["rank"],
                    "ranking_rank": seat["ranking_rank"],
                    "vote_weight": seat["vote_weight"],
                })
            })
            .collect();
        assert_eq!(saved["seats"], Value::from(seats), "at {height}");
        // The penalties of the accused.
        let who = json!({ "validator_identifier": { "address": text(accused) } });
        let evidence = self.relay.ask("/finality/evidence", &who).await;
        let penalties = self.indexer.ask("/validator/penalties", &who);
        assert_eq!(
            penalties["total_count"], evidence["total_count"],
            "at {height}"
        );
        let relay = evidence["evidence"].as_array().expect("a list");
        let saved = penalties["penalties"].as_array().expect("a list");
        for (relay, saved) in relay.iter().zip(saved) {
            for member in ["transaction_identifier", "block_identifier", "kind"] {
                assert_eq!(saved[member], relay[member], "{member} at {height}");
            }
        }
        let validator = self.relay.ask("/finality/validator", &who).await;
        match saved.last() {
            Some(last) if !validator["jailed"].is_null() => {
                let jailed = &validator["jailed"];
                assert_eq!(jailed["until_round"], last["jail_end_round"], "at {height}");
                assert_eq!(
                    jailed["withheld_until_round"], last["withheld_until_round"],
                    "at {height}"
                );
                assert_eq!(
                    jailed["evidence_height"], last["block_identifier"]["index"],
                    "at {height}"
                );
                assert!(
                    last["jail_start_round"].as_u64() <= election["round"].as_u64(),
                    "at {height}"
                );
            }
            Some(last) => {
                let round = election["round"].as_u64().expect("a round");
                assert!(
                    round >= last["jail_end_round"].as_u64().expect("a bound"),
                    "at {height}"
                );
            }
            None => assert_eq!(validator["jailed"], Value::Null, "at {height}"),
        }
    }
}

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_indexer_s_rounds_penalties_and_finalized_events_equal_the_relay_s_figures() {
    let net = Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        lifted::OTHERS,
        lifted::milestones_enforced_with(1, SHORT_JAIL),
    ));
    let mut both = Both {
        net: &net,
        chain: Lifted::new(&net),
        node: net.genesis_state(),
        relay: Relay::start(&net),
        indexer: Indexer::new(&net),
    };
    let register = both.chain.register(0, "extraseat");
    both.accept(1, &[register]).await;
    let vote = both.chain.vote(1, "extraseat");
    both.accept(2, &[vote]).await;
    // A legal double sign in slot 3, carried by the producer of slot 4.
    let slot = 3;
    let accused = both.chain.scheduled(slot);
    assert_ne!(both.chain.scheduled(slot + 1), accused);
    let first = both.chain.forge(slot, &[], SetHash::Round);
    let second = (both.chain).forge(slot, &[both.chain.transfer(1, 2, 1)], SetHash::Round);
    assert_ne!(first, second);
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let evidence = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    both.compare(&accused).await;
    both.take(first).await;
    both.compare(&accused).await;
    both.accept(slot + 1, &[evidence]).await;
    both.compare(&accused).await;
    let record = (both.node.rules())
        .and_then(|rules| rules.penalty(&accused).copied())
        .expect("a penalty record");
    let (mut changes, mut jailed_seen) = (0, 0);
    let mut slot = slot + 2;
    while both.node.round().number() <= record.withheld_until {
        assert!(slot < 200, "the withheld period ends");
        both.accept(slot, &[]).await;
        both.compare(&accused).await;
        let election = both.relay.ask("/finality/election", &json!({})).await;
        changes += usize::from(!election["change"].is_null());
        let who = json!({ "validator_identifier": { "address": text(&accused) } });
        let validator = both.relay.ask("/finality/validator", &who).await;
        jailed_seen += usize::from(!validator["jailed"].is_null());
        slot += 1;
    }
    assert!(changes > 0, "the election recorded a change");
    assert!(jailed_seen > 0, "the accused was jailed");
    assert!(
        both.node.finalized_height().expect("a tally") > 1,
        "the chain finalized blocks"
    );
    let Both { relay, .. } = both;
    relay.stop();
}
