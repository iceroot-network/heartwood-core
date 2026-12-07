//! Two forgers that run one validator's key, followed end to end on a relay that enforces
//! finality, every part in its production form: two forger services (`heartwood_forger`), each
//! with its own directory of signing records and its own relay; the relay's node (a real store,
//! the processor, the pool) with its evidence observer; and the relay's API built as the relay
//! builds it (`context_of`).
//!
//! The first forger signs the validator's block of slot 1 on the relay it is linked to. The other
//! producers never receive that block and build on the genesis block; the chain they make is the
//! one the network keeps. In the validator's next slot the second forger, linked to a relay on
//! that chain and started with its own empty record directory, signs the validator's block: its
//! record never held the first block and the chain shows no block of the validator, so the
//! previous forged height it writes is 0. The two headers are of different slots and contradict
//! (`docs/finality.md` section 8: the second claims a previous block below the first).
//!
//! A node that took the first block, switched to the kept chain and then takes the second
//! forger's block builds the `EVIDENCE` of the two headers itself and offers it to its own pool.
//! The next producer's forger forges the block that carries what the pool collates, the node
//! takes it, and the validator is jailed: `/finality/validator` shows the jail's bounds and
//! `/finality/evidence` lists the evidence, of kind `OverlappingVotes`. Every block is made and
//! signed by the production forger; nothing here alters a byte or a signature.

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
#[path = "../../forger/tests/support/lifted_chain.rs"]
mod lifted_chain;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{Net, Scratch};
use heartwood_api::ApiConfig;
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_crypto::Network;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_database::ReaderPool;
use heartwood_kernel::ManualClock;
use heartwood_pool::{Options, Pool};
use heartwood_primitives::{Address, Hrp};
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::Rules;
use lifted_chain::{
    BLOCK_TIME, LiftedRelay, SEATS, World, first_start_service, hold_all, net_enforced, records_in,
};
use serde_json::{Value, json};

const NETWORK: &str = "iceroot-devnet";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

/// Half a second into `slot`, in milliseconds after the epoch.
fn at_slot(slot: u32) -> i64 {
    i64::from(slot * BLOCK_TIME) * 1000 + 500
}

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

fn id_of(bytes: &[u8]) -> BlockId {
    decode_block(bytes, |version, _| version == 1, true)
        .expect("a block")
        .id
}

/// The view form of the header of the block `bytes` in an `/finality/evidence` entry.
fn header_view(bytes: &[u8]) -> Value {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    json!({
        "height": block.header.height,
        "mhpf": block.header.max_height_previously_forged,
        "mhp": block.header.max_height_prevoted,
        "block_id": hex(block.id.as_bytes()),
    })
}

/// A relay: a node with a pool on a store of its own, and the relay's API over it.
struct Relay {
    node: Node,
    handle: NodeHandle,
    gateway: Gateway,
    clock: Arc<ManualClock>,
}

impl Relay {
    fn start(net: &Arc<Net>, scratch: &Scratch) -> Relay {
        let config = NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        };
        let clock = Arc::new(ManualClock::new(at_slot(1)));
        let mut parts = NodeParts::new(Arc::clone(&clock) as Arc<dyn heartwood_kernel::Clock>);
        let pool =
            Pool::open(Options::defaults(&scratch.dir.join("pool"), 2), None).expect("a pool");
        parts.pool = Some(Box::new(pool));
        let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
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
            clock: clock.clone(),
            software_version: "0.0.0".to_owned(),
        });
        Relay {
            gateway: Gateway::new(context),
            node,
            handle,
            clock,
        }
    }

    fn tip(&self) -> (u32, BlockId) {
        let status = self.handle.status().expect("a status");
        (status.height, status.id)
    }

    async fn settle(&self) {
        let status = self.handle.queue_status();
        // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
        for _ in 0..6_000 {
            let queue = *status.borrow();
            if queue.queued == 0 && !queue.running {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the node did not settle");
    }

    /// Hand the node `bytes` with the clock in the block's slot, and wait until it judged them.
    async fn hand(&self, bytes: &[u8]) {
        let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
        self.clock.set(at_slot(block.header.timestamp / BLOCK_TIME));
        self.handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.to_vec(),
                },
                false,
            )
            .expect("queued");
        self.settle().await;
    }

    /// The status and the parsed body of `path` with `body` over the relay's API.
    async fn ask(&self, path: &str, body: &Value) -> (u16, Value) {
        let request = PlainRequest {
            method: "POST".into(),
            target: format!("/api{path}"),
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.to_string().into_bytes(),
            client: SocketAddr::from(([203, 0, 113, 7], 4000)),
        };
        let response = self.gateway.respond(request).await;
        let body = serde_json::from_slice(&response.body).expect("a JSON answer");
        (response.status, body)
    }

    fn stop(self) {
        drop(self.gateway);
        self.node.stop().expect("a clean stop");
    }
}

/// The body of a request for `validator` on the test's network.
fn for_validator(validator: &Address) -> Value {
    json!({
        "network_identifier": { "blockchain": "iceroot", "network": NETWORK },
        "validator_identifier": { "address": validator.to_text(Hrp::Tice) },
    })
}

/// A relay stand-in of its own on `net`, with its clock: what one forger is linked to.
fn linked(net: &Arc<Net>) -> World {
    let clock = Arc::new(lifted_chain::ManualClock::default());
    World {
        net: net.clone(),
        relay: LiftedRelay::new(net, &clock),
        clock,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_offers_the_evidence_of_two_forgers_of_one_key_across_slots_and_the_validator_is_jailed()
 {
    let net = net_enforced(1);
    // The relay the first forger is linked to, and the relay on the chain the network keeps.
    let alone = linked(&net);
    let kept = linked(&net);
    let validator = alone.producer_of(1);
    let index = alone.index_of(&validator);
    let key_of = || hold_all(&net, None).swap_remove(index);
    let mut rest = hold_all(&net, None);
    rest.swap_remove(index);

    // The first forger signs the validator's block of slot 1; only its own relay takes it.
    let dir_one = Scratch::new("fin4-two-forgers-one");
    let forger_one =
        first_start_service(&net, &alone.relay, &alone.clock, &dir_one, vec![key_of()]);
    assert_eq!(alone.forged(&forger_one, 1).await, 2);
    let first = alone
        .relay
        .posted()
        .pop()
        .expect("the first forger's block");

    // The other producers build on the genesis block, up to the validator's next slot.
    let dir_rest = Scratch::new("fin4-two-forgers-rest");
    let others = first_start_service(&net, &kept.relay, &kept.clock, &dir_rest, rest);
    kept.forged(&others, 2).await;
    kept.forged(&others, 3).await;
    let mut slot = SEATS;
    while kept.producer_of(slot) != validator {
        kept.forged(&others, slot).await;
        slot += 1;
        assert!(slot < 3 * SEATS, "the validator keeps its seat in round 2");
    }
    let before = kept.relay.posted();

    // The second forger, with a record directory of its own, signs the validator's next block
    // on the kept chain: its record never held the first block.
    let dir_two = Scratch::new("fin4-two-forgers-two");
    let forger_two = first_start_service(&net, &kept.relay, &kept.clock, &dir_two, vec![key_of()]);
    let second_height = kept.forged(&forger_two, slot).await;
    let second = kept
        .relay
        .posted()
        .pop()
        .expect("the second forger's block");
    let (one, two) = (records_in(&net, &dir_one), records_in(&net, &dir_two));
    let bound = |records: &heartwood_forger::signing_record_by_validator::ValidatorRecords| {
        records.get(&validator).map(|record| record.height_bound())
    };
    assert_eq!((bound(&one), bound(&two)), (Some(2), Some(second_height)));
    let (a, b) = (signed_header(&first), signed_header(&second));
    assert_eq!((a.header().height, b.header().height), (2, second_height));
    assert_eq!(b.header().max_height_previously_forged, 0);
    assert_ne!(
        a.header().timestamp / BLOCK_TIME,
        b.header().timestamp / BLOCK_TIME
    );
    let object = Evidence::new(a, b).expect("an object");
    let expected = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");

    // The node takes the first block, then switches to the kept chain, which is longer.
    let scratch = Scratch::new("fin4-two-forgers-relay");
    let relay = Relay::start(&net, &scratch);
    let genesis = relay.tip().1;
    relay.hand(&first).await;
    assert_eq!(relay.tip(), (2, id_of(&first)));
    relay.clock.set(at_slot(3));
    let offer = BranchOffer {
        common: 1,
        parent: genesis,
        ids: before[..2].iter().map(|bytes| id_of(bytes)).collect(),
        blocks: (before[..2].iter())
            .map(|bytes| IncomingBlock {
                bytes: bytes.clone(),
            })
            .collect(),
        received: None,
    };
    let outcome = relay.handle.offer_branch(offer).await.expect("an answer");
    assert_eq!(
        outcome,
        SwitchOutcome::Applied {
            removed: 1,
            holds_last: true
        }
    );
    for block in &before[2..] {
        relay.hand(block).await;
    }
    assert_eq!(relay.tip().0, second_height - 1);
    assert_eq!(relay.handle.pool_size(), 0, "nothing contradicts so far");

    // The second forger's block: the node's observer builds the evidence and offers it.
    relay.hand(&second).await;
    assert_eq!(relay.tip(), (second_height, id_of(&second)));
    assert_eq!(
        relay.handle.pool_size(),
        1,
        "the observer offered one evidence"
    );
    let news = relay.handle.committed().evidence_news.clone();
    assert_eq!(news.len(), 1, "the relay is to announce it");
    assert_eq!(news[0].1, expected.id().0);
    let candidates =
        tokio::task::block_in_place(|| relay.handle.collate_blocking(true, Vec::new()))
            .expect("candidates");
    assert_eq!(candidates, vec![expected.bytes().to_vec()]);

    // The next producer's forger forges the block that carries what the pool collated.
    assert_ne!(kept.producer_of(slot + 1), validator, "another producer");
    *kept.relay.pool.lock().unwrap() = candidates;
    let carrier_height = kept.forged(&others, slot + 1).await;
    let carrier = kept.relay.posted().pop().expect("the carrier");
    let carried = decode_block(&carrier, |version, _| version == 1, true).expect("a block");
    assert_eq!(carried.header.number_of_transactions, 1);
    relay.hand(&carrier).await;
    assert_eq!(relay.tip(), (carrier_height, id_of(&carrier)));
    assert_eq!(relay.handle.pool_size(), 0, "the block took the evidence");
    let record = (relay.handle.committed().rules.as_ref())
        .and_then(|rules| rules.penalty(&validator).copied())
        .expect("the validator is penalized");
    let built = kept
        .relay
        .with_state(|state| {
            state
                .rules()
                .and_then(|rules| rules.penalty(&validator).copied())
        })
        .expect("a record on the forgers' relay");
    assert_eq!(record, built);
    assert_eq!(record.evidence_height, carrier_height);

    // The relay's API: the validator is jailed with its bounds, and the evidence is listed.
    let (status, body) = relay
        .ask("/finality/validator", &for_validator(&validator))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["jailed"],
        json!({
            "until_round": record.jail_end,
            "withheld_until_round": record.withheld_until,
            "evidence_height": record.evidence_height,
        }),
        "{body}"
    );
    let (status, body) = relay
        .ask("/finality/evidence", &for_validator(&validator))
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["total_count"], 1, "{body}");
    let entry = &body["evidence"][0];
    assert_eq!(
        entry["transaction_identifier"],
        json!({ "hash": hex(&expected.id().0) })
    );
    assert_eq!(
        entry["block_identifier"],
        json!({ "index": carrier_height, "hash": hex(id_of(&carrier).as_bytes()) })
    );
    assert_eq!(entry["kind"], "OverlappingVotes");
    let (a, b) = (object.first().id(), object.second().id());
    let view_of = |id: BlockId| header_view(if id == id_of(&first) { &first } else { &second });
    assert_eq!(
        (&entry["a"], &entry["b"]),
        (&view_of(a), &view_of(b)),
        "{entry}"
    );
    relay.stop();
}
