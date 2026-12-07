//! A double sign followed end to end on a relay that enforces finality, every part in its
//! production form: the relay's node (a real store, the processor, the pool), the relay's API built
//! as the relay builds it (`context_of`), the finality view the relay answers a forger with
//! (`own_latest::finality_view` over the published view and the store), and the forger's own
//! block assembly (`heartwood_forger::block`).
//!
//! A seated validator's key signs two blocks of one slot on one parent (one empty, one holding a
//! transfer), each made by the production builders and signed once with that key in force, as an
//! operator who runs one key in two forgers would. The node takes the first, then the second makes
//! the pair: the node demotes its tip, and its evidence observer builds the `EVIDENCE` of the two
//! headers and offers it to its own pool. The next producer's block carries what the pool collates,
//! and the double signer is jailed: `/finality/validator` shows the jail's bounds and
//! `/finality/evidence` lists the evidence. The jailed validator keeps its seat (no other
//! validator can enter) and forges again: its forger reads its withheld bound from the relay's
//! finality view, hashes the withheld payout in the rounds below the bound and the full payout from
//! the bound's round on, and the node takes every one of its blocks. Nothing here alters a byte or
//! a signature.
//!
//! The same double sign across a stop and a start of the relay from its stored records: the
//! penalty, the recorded pair, the withheld bound and the jail are kept, and the store then takes
//! the chain back through its stored undo records to the block below the evidence block.
//!
//! A double sign above the lift with a registration in its evidence block, so that a set change is
//! recorded while the accused is jailed: the relay starts from its records at each of these
//! states, and the store takes the chain back to a height digest of ten sections. And the withheld
//! payout in the last withheld round and the first paid round, each forged on a relay that has just
//! started from its records.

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

use common::{Net, Scratch};
use heartwood_api::ApiConfig;
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
    RestorePath, restore,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_core::app::chain::Published;
use heartwood_core::app::own_latest::finality_view;
use heartwood_crypto::Network;
use heartwood_crypto::blocks::{BlockId, decode_block};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_database::ReaderPool;
use heartwood_forger::block::{BlockRules, SlotFacts, assemble, seal, withheld_in};
use heartwood_kernel::ManualClock;
use heartwood_p2p::chain::ChainBlock;
use heartwood_pool::{Options, Pool};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Hrp, SigningTag};
use heartwood_state::digest::csd2;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, SetHash};
use serde_json::{Value, json};

const NETWORK: &str = "iceroot-devnet";

/// A jail of two election checks and a withheld period of four rounds, an election check every
/// round: the withholding outlasts the jail.
const JAIL: u32 = 2;
const WITHHELD: u32 = 4;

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

/// A relay: a node with a pool on a store of its own, and the relay's API over it.
struct Relay {
    node: Node,
    handle: NodeHandle,
    gateway: Gateway,
    readers: Arc<ReaderPool>,
    clock: Arc<ManualClock>,
    scratch: Scratch,
}

impl Relay {
    fn start(net: &Arc<Net>) -> Relay {
        Relay::start_on(net, Scratch::new("double-sign-end-to-end"), 1)
    }

    /// A relay on the store of `scratch`, with the clock in `slot`.
    fn start_on(net: &Arc<Net>, scratch: Scratch, slot: u32) -> Relay {
        let config = NodeConfig {
            rules: Rules(Arc::clone(net)),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        };
        let clock = Arc::new(ManualClock::new(at_slot(slot)));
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
                readers: Arc::clone(&readers),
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
            readers,
            clock,
            scratch,
        }
    }

    fn height(&self) -> u32 {
        self.handle.status().expect("a status").height
    }

    /// Hand the node `bytes` with the clock in the block's slot, and wait until it judged them.
    async fn hand(&self, slot: u32, bytes: &[u8]) {
        self.clock.set(at_slot(slot));
        self.handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.to_vec(),
                },
                false,
            )
            .expect("queued");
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

    /// The finality view the relay answers its forger with for `validator` (the forger's
    /// `getFinalityView`): the published view of the node's tip `tip` over the store.
    fn view_for(
        &self,
        validator: &Address,
        tip: &[u8],
    ) -> heartwood_p2p_wire::internal::finality_view::FinalityView {
        let committed = self.handle.committed();
        let block = Arc::new(ChainBlock::decode(tip).expect("the tip's block"));
        assert_eq!(block.id, committed.tip.id, "the tip's bytes");
        let published = Published::new(committed, vec![block]).expect("a published view");
        tokio::task::block_in_place(|| {
            finality_view(&published, self.readers.as_ref(), &[*validator], 0).expect("a view")
        })
    }

    fn stop(self) {
        drop(self.gateway);
        self.node.stop().expect("a clean stop");
    }

    /// Stop the relay and keep its store.
    fn stop_keeping(self) -> Scratch {
        drop(self.gateway);
        drop(self.readers);
        self.node.stop().expect("a clean stop");
        self.scratch
    }
}

/// The body of a request for `validator` on the test's network.
fn for_validator(validator: &Address) -> Value {
    json!({
        "network_identifier": { "blockchain": "iceroot", "network": NETWORK },
        "validator_identifier": { "address": validator.to_text(Hrp::Tice) },
    })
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

/// The block of `slot` as the forger of `producer` makes it on the relay's view: the facts of the
/// slot (its height, time, parent and reward, plain values of the honest block `honest` of the
/// slot), the withheld decision from the bound the view gives the producer, the finality fields
/// from the view, the set hash of the round, assembled and sealed by the forger's own code and
/// signed once with the producer's key in force. Answers the bytes and whether it is withheld.
fn forged_on_view(
    net: &Net,
    chain: &Lifted<'_>,
    relay: &Relay,
    (slot, producer): (u32, Address),
    (tip, honest): (&[u8], &[u8]),
) -> (Vec<u8>, bool) {
    let view = relay.view_for(&producer, tip);
    let bound = view
        .withheld_until_round_of(&producer)
        .expect("the producer's entry");
    let round = chain.round_for(slot).number();
    let header = decode_block(honest, |version, _| version == 1, true)
        .expect("a block")
        .header;
    let withheld = withheld_in(round, bound);
    let facts = SlotFacts {
        height: header.height,
        timestamp: header.timestamp,
        previous_block: header.previous_block,
        producer: *producer.as_bytes(),
        reward: header.reward,
        withheld,
    };
    let rules = BlockRules::from_params(net.milestones.at(header.height)).expect("block rules");
    let mut block = assemble(&facts, &rules, &[]).expect("an unsigned block");
    block.header.max_height_previously_forged = view.own_latest_of(&producer).expect("an entry");
    block.header.max_height_prevoted = view.expected_max_height_prevoted();
    block.header.validator_set_hash = header.validator_set_hash;
    let id = block.id().expect("an id");
    let signature = sign(
        chain.key_in(&producer, round),
        &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
    )
    .expect("a signature");
    let forged = seal(&block, signature.as_bytes()).expect("a sealed block");
    (forged.bytes, withheld)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_double_sign_is_followed_from_its_demotion_to_the_jailed_forger_s_payouts() {
    let net = Arc::new(lifted::net_penalised(1, JAIL, WITHHELD));
    let mut chain = Lifted::new(&net);
    let relay = Relay::start(&net);

    // The double sign of slot 1 on the genesis block.
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    assert_ne!(id_of(&first), id_of(&second));
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let expected: Transaction<Operation> =
        evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
            .expect("an evidence");

    // The node takes the first block; the second makes the pair: the tip is demoted, and the
    // observer offers the evidence to the pool and lists it for the relay's announcements.
    relay.hand(1, &first).await;
    assert_eq!(relay.height(), 2);
    relay.hand(1, &second).await;
    assert_eq!(relay.height(), 1, "the tip was demoted");
    assert_eq!(
        relay.handle.pool_size(),
        1,
        "the observer offered one evidence"
    );
    let news = relay.handle.committed().evidence_news.clone();
    assert_eq!(news.len(), 1, "the relay is to announce it");
    assert_eq!(news[0].1, expected.id().0);

    // The pool collates it, and the next producer's block carries it.
    let candidates =
        tokio::task::block_in_place(|| relay.handle.collate_blocking(true, Vec::new()))
            .expect("candidates");
    assert_eq!(candidates, vec![expected.bytes().to_vec()]);
    assert_ne!(chain.scheduled(2), signer, "another producer carries it");
    let carried = chain.accept(2, std::slice::from_ref(&expected));
    relay.hand(2, &carried).await;
    assert_eq!(relay.height(), 2);
    assert_eq!(relay.handle.pool_size(), 0, "the block took the evidence");
    let record = (relay.handle.committed().rules.as_ref())
        .and_then(|rules| rules.penalty(&signer).copied())
        .expect("the double signer is penalized");
    let built = (chain.state.rules())
        .and_then(|rules| rules.penalty(&signer).copied())
        .expect("a record on the builder's chain");
    assert_eq!(record, built);
    assert_eq!(record.evidence_height, 2);
    let round = chain.state.round().number();
    assert!(round < record.jail_end, "jailed");
    assert!(
        record.jail_end < record.withheld_until,
        "withheld beyond the jail"
    );

    // The relay's API: the validator is jailed with its bounds, and the evidence is listed.
    let (status, body) = relay
        .ask("/finality/validator", &for_validator(&signer))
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
    assert_eq!(body["eligible"], false, "{body}");
    let (status, body) = relay
        .ask("/finality/evidence", &for_validator(&signer))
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
        json!({ "index": 2, "hash": hex(id_of(&carried).as_bytes()) })
    );
    assert_eq!(entry["kind"], "DoubleForge");
    let mut views = [header_view(&first), header_view(&second)];
    let key = |view: &Value| {
        (
            view["mhpf"].as_u64(),
            view["mhp"].as_u64(),
            view["height"].as_u64(),
            view["block_id"].as_str().map(str::to_owned),
        )
    };
    views.sort_by_key(key);
    assert_eq!(
        (&entry["a"], &entry["b"]),
        (&views[0], &views[1]),
        "{entry}"
    );

    // The jailed validator forges again: each of its blocks is made by the forger's code on the
    // relay's view, is the block the rules expect (the builder's own for the slot) and is taken.
    let (mut withheld_taken, mut paid_taken) = (0, 0);
    let mut tip = carried;
    let mut slot = 3;
    while chain.state.round().number() <= record.withheld_until + 1 {
        assert!(slot < 200, "the withheld period ends");
        let bytes = if chain.scheduled(slot) == signer {
            let honest = chain.forge(slot, &[], SetHash::Round);
            let (forged, withheld) =
                forged_on_view(&net, &chain, &relay, (slot, signer), (&tip, &honest));
            assert_eq!(
                id_of(&forged),
                id_of(&honest),
                "slot {slot}: the forger's block is the one the rules expect"
            );
            assert_eq!(
                withheld,
                chain.round_for(slot).number() < record.withheld_until,
                "slot {slot}"
            );
            if withheld {
                withheld_taken += 1;
            } else {
                paid_taken += 1;
            }
            chain.apply(forged.clone()).expect("the forger's block");
            forged
        } else {
            chain.accept(slot, &[])
        };
        let before = relay.height();
        relay.hand(slot, &bytes).await;
        assert_eq!(
            relay.height(),
            before + 1,
            "slot {slot}: the node takes the block"
        );
        assert_eq!(relay.handle.status().expect("a status").id, id_of(&bytes));
        tip = bytes;
        slot += 1;
    }
    assert!(withheld_taken > 0, "a withheld block was forged and taken");
    assert!(
        paid_taken > 0,
        "a paid block after the period was forged and taken"
    );
    relay.stop();
}

/// The double sign of the test above, across a stop and a start of the relay. After the evidence
/// block and the blocks up to the jailed validator's next slot the relay stops: its store starts
/// from its records (the chain record's rules part and the tails of the validator records) with
/// the chain's state and height digest, ten sections. The relay starts again from them: the
/// penalty record, the recorded pair, the withheld bound and the jail it answers are those before
/// the stop, and the jailed validator's next block, made by the forger's code on the restarted
/// relay's view, is withheld and taken. The relay stops again, and its store takes the chain back
/// block by block through the undo records it puts back at each start, to the block below the
/// evidence block: every state on the way is the chain's at that height, and at the end the
/// penalty and the pair are gone and the height digest is the one before the evidence block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_double_sign_s_penalty_is_kept_across_a_start_from_the_records_and_taken_back_through_them()
 {
    let net = Arc::new(lifted::net_penalised(1, JAIL, WITHHELD));
    let mut chain = Lifted::new(&net);
    // The chain's state at every height: `states[n]` is at height `n + 1`.
    let mut states = vec![chain.state.clone()];
    let relay = Relay::start_on(&net, Scratch::new("double-sign-records"), 1);

    // The double sign of slot 1 on the genesis block, the demotion, and the evidence carried by
    // the next producer's block.
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let expected: Transaction<Operation> =
        evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
            .expect("an evidence");
    relay.hand(1, &first).await;
    relay.hand(1, &second).await;
    assert_eq!(relay.height(), 1, "the tip was demoted");
    assert_eq!(
        relay.handle.pool_size(),
        1,
        "the observer offered one evidence"
    );
    let carried = chain.accept(2, std::slice::from_ref(&expected));
    states.push(chain.state.clone());
    relay.hand(2, &carried).await;
    assert_eq!(relay.height(), 2);
    assert_eq!(relay.handle.pool_size(), 0, "the block took the evidence");

    // The blocks of the other producers up to the jailed validator's next slot.
    let mut tip = carried;
    let mut slot = 3;
    while chain.scheduled(slot) != signer {
        assert!(slot < 40, "the jailed validator forges again");
        let bytes = chain.accept(slot, &[]);
        states.push(chain.state.clone());
        relay.hand(slot, &bytes).await;
        assert_eq!(relay.handle.status().expect("a status").id, id_of(&bytes));
        tip = bytes;
        slot += 1;
    }

    // What the relay holds before the stop: the chain's own penalty record and pair.
    let rules = chain.state.rules().expect("an enforced chain");
    let record = *rules
        .penalty(&signer)
        .expect("the double signer is penalized");
    let pairs: Vec<([u8; 32], [u8; 32])> = rules.penalties().pairs_of(&signer).collect();
    assert_eq!(pairs.len(), 1, "the recorded pair");
    let committed = relay.handle.committed();
    let held = committed.rules.clone().expect("the relay's rules state");
    assert_eq!(held.penalty(&signer), Some(&record));
    assert_eq!(
        held.penalties().pairs_of(&signer).collect::<Vec<_>>(),
        pairs
    );
    let withheld = committed.withheld.clone();
    assert!(
        withheld.contains(&(*signer.as_bytes(), record.withheld_until)),
        "{withheld:?}"
    );
    let round = chain.round_for(slot).number();
    assert!(
        round < record.jail_end,
        "still jailed in the next slot's round"
    );
    let (status, answer) = relay
        .ask("/finality/validator", &for_validator(&signer))
        .await;
    assert_eq!(status, 200, "{answer}");
    let jailed = answer["jailed"].clone();
    assert_eq!(
        jailed,
        json!({
            "until_round": record.jail_end,
            "withheld_until_round": record.withheld_until,
            "evidence_height": record.evidence_height,
        })
    );
    let digest = csd2(&chain.state).expect("a digest");
    assert!(digest.finality_rules.is_some(), "the tenth section");
    let at_stop = relay.handle.status().expect("a status");
    let scratch = relay.stop_keeping();

    // The store starts from its records, with the chain's state and height digest.
    {
        let mut store = scratch.open();
        let started =
            restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
        assert_eq!(started.path, RestorePath::FromRecords);
        assert_eq!(started.state, chain.state);
        assert_eq!(csd2(&started.state).expect("a digest"), digest);
        let stored = started.state.rules().expect("the rules state").record();
        assert_eq!(stored.penalties.get(&signer), Some(&record));
        let stored_pairs: Vec<([u8; 32], [u8; 32])> = (stored.pairs.iter())
            .filter(|(accused, _, _)| *accused == signer)
            .map(|(_, a, b)| (*a, *b))
            .collect();
        assert_eq!(stored_pairs, pairs);
    }

    // The relay starts again from its records and answers as before the stop.
    let relay = Relay::start_on(&net, scratch, slot);
    assert_eq!(relay.node.restore_path(), RestorePath::FromRecords);
    let status = relay.handle.status().expect("a status");
    assert_eq!((status.height, status.id), (at_stop.height, at_stop.id));
    let committed = relay.handle.committed();
    let held = committed.rules.clone().expect("the relay's rules state");
    assert_eq!(held.penalty(&signer), Some(&record));
    assert_eq!(
        held.penalties().pairs_of(&signer).collect::<Vec<_>>(),
        pairs
    );
    assert_eq!(committed.withheld, withheld);
    let (status, answer) = relay
        .ask("/finality/validator", &for_validator(&signer))
        .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["jailed"], jailed, "{answer}");
    assert_eq!(answer["eligible"], false, "{answer}");

    // The jailed validator's next block, made on the restarted relay's view, is withheld and taken.
    let honest = chain.forge(slot, &[], SetHash::Round);
    let (forged, withheld_block) =
        forged_on_view(&net, &chain, &relay, (slot, signer), (&tip, &honest));
    assert!(
        withheld_block,
        "the bound read after the start withholds the payout"
    );
    assert_eq!(
        id_of(&forged),
        id_of(&honest),
        "the forger's block is the one the rules expect"
    );
    chain.apply(forged.clone()).expect("the forger's block");
    states.push(chain.state.clone());
    relay.hand(slot, &forged).await;
    assert_eq!(relay.handle.status().expect("a status").id, id_of(&forged));
    let scratch = relay.stop_keeping();

    // The store takes the chain back through its stored undo records, one block a start, to the
    // block below the evidence block.
    let top = chain.state.height();
    for height in (2..=top).rev() {
        let mut store = scratch.open();
        let started =
            restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
        assert_eq!(
            started.path,
            RestorePath::FromRecords,
            "the start at {height}"
        );
        let mut back = started.state;
        let index = usize::try_from(height).expect("an index");
        assert_eq!(back, states[index - 1], "the records at {height}");
        let (_, undo) = back
            .newest_undo()
            .expect("the undo record the store put back");
        let undo = undo.clone();
        back.revert_last_block()
            .unwrap_or_else(|error| panic!("the revert of {height}: {error}"));
        assert_eq!(back, states[index - 2], "below {height}");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_reverted(&back, &undo)
            .expect("the revert's rows");
        writer.commit().expect("the chunk");
    }
    let mut store = scratch.open();
    let started =
        restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(started.state.height(), 1);
    let rules = started.state.rules().expect("the rules state");
    assert_eq!(rules.penalty(&signer), None, "the penalty is gone");
    assert_eq!(
        rules.penalties().pairs_of(&signer).count(),
        0,
        "the pair is gone"
    );
    assert_eq!(
        csd2(&started.state).expect("a digest"),
        csd2(&states[0]).expect("a digest"),
        "the digest before the evidence block"
    );
}

/// The withheld bound the relay's finality view gives `producer` on the node's tip `tip`.
fn bound_on_view(relay: &Relay, producer: &Address, tip: &[u8]) -> u32 {
    relay
        .view_for(producer, tip)
        .withheld_until_round_of(producer)
        .expect("the producer's entry")
}

/// Stop the relay, check that its store starts from its records with the chain's state and height
/// digest, and start the relay again on them with the clock in `slot`: the restarted relay holds
/// the chain's rules record and the withheld bounds it held before the stop.
fn restart_from_records(
    net: &Arc<Net>,
    relay: Relay,
    chain: &Lifted<'_>,
    slot: u32,
    at: &str,
) -> Relay {
    let withheld = relay.handle.committed().withheld.clone();
    let scratch = relay.stop_keeping();
    {
        let mut store = scratch.open();
        let started =
            restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
        assert_eq!(started.path, RestorePath::FromRecords, "{at}");
        assert_eq!(
            started.state, chain.state,
            "{at}: the records give the chain's state"
        );
        assert_eq!(
            csd2(&started.state).expect("a digest"),
            csd2(&chain.state).expect("a digest"),
            "{at}"
        );
    }
    let relay = Relay::start_on(net, scratch, slot);
    assert_eq!(relay.node.restore_path(), RestorePath::FromRecords, "{at}");
    let committed = relay.handle.committed();
    assert_eq!(
        committed
            .rules
            .as_ref()
            .map(|rules| rules.record().encode()),
        chain.state.rules().map(|rules| rules.record().encode()),
        "{at}: the restarted relay's rules state"
    );
    assert_eq!(committed.withheld, withheld, "{at}: the withheld bounds");
    relay
}

/// A double sign above the lift, across starts from the stored records, taken back to a height
/// digest of ten sections. The relay takes an honest block (the lift), the scheduled producer's two
/// blocks of the next slot make the pair, the relay demotes its tip and its observer offers the
/// evidence; the next producer's block carries it with a registration, and the election check then
/// records a set change while the accused is jailed. The jailed validator's blocks are made by the
/// forger's code on the relay's view (the bound the view gives is the penalty's withheld bound) and
/// taken, until the change takes it out of its seat and four slots more. The relay stops and starts
/// from its records after the lift, after the evidence block, at the election block that records
/// the change and at the first withheld block: each start gives the chain's state, and the
/// restarted relay holds the same rules record, withheld bounds and jail. The store then takes the
/// chain back through its stored undo records, a start from the records at every step, to the block
/// below the evidence block: the penalty, the pair and the registration are gone and the height
/// digest, ten sections, is the one before the evidence block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_double_sign_above_the_lift_is_kept_across_starts_from_the_records_and_taken_back_to_ten_sections()
 {
    let net = Arc::new(lifted::net_penalised(1, 8, 16));
    let mut chain = Lifted::new(&net);
    // The chain's state at every height: `states[n]` is at height `n + 1`.
    let mut states = vec![chain.state.clone()];
    let relay = Relay::start_on(&net, Scratch::new("double-sign-above-the-lift"), 1);

    // An honest block at slot 1 (the lift, height 2).
    let lift = chain.accept(1, &[]);
    states.push(chain.state.clone());
    relay.hand(1, &lift).await;
    assert_eq!(relay.height(), 2);
    let relay = restart_from_records(&net, relay, &chain, 2, "after the lift");

    // The double sign of slot 2 on height 2: the node demotes its tip and the observer offers.
    let signer = chain.scheduled(2);
    let first = chain.forge(2, &[], SetHash::Round);
    let second = chain.forge(2, &[chain.transfer(1, 2, 1)], SetHash::Round);
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let expected: Transaction<Operation> =
        evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(3)))
            .expect("an evidence");
    relay.hand(2, &first).await;
    assert_eq!(relay.height(), 3);
    relay.hand(2, &second).await;
    assert_eq!(relay.height(), 2, "the tip was demoted");
    assert_eq!(
        relay.handle.pool_size(),
        1,
        "the observer offered one evidence"
    );
    let candidates =
        tokio::task::block_in_place(|| relay.handle.collate_blocking(true, Vec::new()))
            .expect("candidates");
    assert_eq!(candidates, vec![expected.bytes().to_vec()]);

    // The next producer carries the evidence and a registration (the evidence block, height 3).
    assert_ne!(chain.scheduled(3), signer, "another producer carries it");
    let register = chain.register(0, "extraseat");
    let carried = chain.accept(3, &[expected.clone(), register]);
    states.push(chain.state.clone());
    relay.hand(3, &carried).await;
    assert_eq!(relay.height(), 3);
    assert_eq!(relay.handle.pool_size(), 0, "the block took the evidence");
    let mut relay = restart_from_records(&net, relay, &chain, 3, "after the evidence block");
    let record = *(chain.state.rules())
        .and_then(|rules| rules.penalty(&signer))
        .expect("the double signer is penalized");
    assert_eq!(record.evidence_height, 3);

    // On: the jailed validator's slots by the forger's code on the relay's view; a stop and a start
    // from the records at the election block that records the change, and at the first withheld
    // block; on until the change takes the accused out of its seat, and four slots more.
    let mut tip = carried;
    let mut slot = 4;
    let (mut pending_at, mut withheld_at, mut left_at) = (None, None, None);
    loop {
        assert!(slot < 120, "the change takes effect");
        let ours = chain.scheduled(slot) == signer;
        let bytes = if ours {
            let honest = chain.forge(slot, &[], SetHash::Round);
            let bound = bound_on_view(&relay, &signer, &tip);
            assert_eq!(
                bound, record.withheld_until,
                "slot {slot}: the bound from the view"
            );
            let (forged, withheld) =
                forged_on_view(&net, &chain, &relay, (slot, signer), (&tip, &honest));
            assert_eq!(
                id_of(&forged),
                id_of(&honest),
                "slot {slot}: the forger's block is the one the rules expect"
            );
            assert!(withheld, "slot {slot}: withheld while jailed");
            chain.apply(forged.clone()).expect("the forger's block");
            forged
        } else {
            chain.accept(slot, &[])
        };
        states.push(chain.state.clone());
        relay.hand(slot, &bytes).await;
        assert_eq!(relay.handle.status().expect("a status").id, id_of(&bytes));
        tip = bytes;
        let height = chain.state.height();
        let pending =
            (chain.state.rules()).is_some_and(|rules| rules.set_change().pending.is_some());
        let jailed = chain.state.round().number() < record.jail_end;
        if pending_at.is_none() && pending && jailed {
            pending_at = Some(height);
            relay = restart_from_records(&net, relay, &chain, slot, "at the election block");
        }
        if withheld_at.is_none() && ours {
            withheld_at = Some(height);
            let (status, answer) = relay
                .ask("/finality/validator", &for_validator(&signer))
                .await;
            assert_eq!(status, 200, "{answer}");
            assert_eq!(answer["eligible"], false, "{answer}");
            relay = restart_from_records(&net, relay, &chain, slot, "at the withheld block");
            let (status, again) = relay
                .ask("/finality/validator", &for_validator(&signer))
                .await;
            assert_eq!(status, 200, "{again}");
            assert_eq!(again["jailed"], answer["jailed"], "{again}");
        }
        if left_at.is_none() && !chain.state.round().seated().contains(&signer) {
            left_at = Some(slot);
        }
        if left_at.is_some_and(|at| slot >= at + 4) {
            break;
        }
        slot += 1;
    }
    assert!(
        pending_at.is_some(),
        "a set change pending while the accused is jailed"
    );
    assert!(
        withheld_at.is_some(),
        "a withheld block of the jailed validator"
    );
    assert!(
        chain.state.round().number() < record.jail_end,
        "still jailed at the top"
    );
    let scratch = relay.stop_keeping();

    // The store takes the chain back through its stored undo records, a start from the records at
    // every step, to the block below the evidence block (height 2).
    let top = chain.state.height();
    for height in (3..=top).rev() {
        let mut store = scratch.open();
        let started =
            restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
        assert_eq!(
            started.path,
            RestorePath::FromRecords,
            "the start at {height}"
        );
        let index = usize::try_from(height).expect("an index");
        assert_eq!(started.state, states[index - 1], "the records at {height}");
        let mut back = started.state;
        let (_, undo) = back
            .newest_undo()
            .expect("the undo record the store put back");
        let undo = undo.clone();
        back.revert_last_block()
            .unwrap_or_else(|error| panic!("the revert of {height}: {error}"));
        assert_eq!(back, states[index - 2], "below {height}");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_reverted(&back, &undo)
            .expect("the revert's rows");
        writer.commit().expect("the chunk");
    }
    let mut store = scratch.open();
    let started =
        restore(&mut store, net.as_ref(), &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(started.path, RestorePath::FromRecords);
    assert_eq!(started.state.height(), 2);
    assert_eq!(started.state, states[1]);
    let rules = started.state.rules().expect("the rules state");
    assert_eq!(rules.penalty(&signer), None, "the penalty is gone");
    assert_eq!(
        rules.penalties().pairs_of(&signer).count(),
        0,
        "the pair is gone"
    );
    assert!(
        !(started.state.ledger().validators().iter())
            .any(|validator| validator.account == net.others[0].address),
        "the registration is gone"
    );
    let digest = csd2(&states[1]).expect("a digest");
    assert!(digest.finality_rules.is_some(), "the tenth section");
    assert_eq!(
        csd2(&started.state).expect("a digest"),
        digest,
        "the digest before the evidence block"
    );
}

/// The withheld payout in the last withheld round and in the first paid round, each block made by
/// the forger's code on the view of a relay that has just started from its stored records: the
/// restarted relay holds the withheld bounds it held before the stop, the block of the last
/// withheld round is withheld (the bound the view gives is the penalty's), the block of the first
/// paid round is paid, and the node takes both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_withheld_and_the_first_paid_round_are_forged_on_a_relay_just_started_from_its_records()
 {
    let net = Arc::new(lifted::net_penalised(1, JAIL, WITHHELD));
    let mut chain = Lifted::new(&net);
    let mut relay = Relay::start_on(&net, Scratch::new("double-sign-withheld-boundary"), 1);

    // The double sign of slot 1 on the genesis block, and the evidence carried in slot 2.
    let signer = chain.scheduled(1);
    let first = chain.forge(1, &[], SetHash::Round);
    let second = chain.forge(1, &[chain.transfer(1, 2, 1)], SetHash::Round);
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let expected: Transaction<Operation> =
        evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
            .expect("an evidence");
    relay.hand(1, &first).await;
    relay.hand(1, &second).await;
    assert_eq!(relay.height(), 1, "the tip was demoted");
    assert_eq!(
        relay.handle.pool_size(),
        1,
        "the observer offered one evidence"
    );
    let carried = chain.accept(2, std::slice::from_ref(&expected));
    relay.hand(2, &carried).await;
    assert_eq!(relay.height(), 2);
    let record = *(chain.state.rules())
        .and_then(|rules| rules.penalty(&signer))
        .expect("the double signer is penalized");
    let last_withheld = record.withheld_until - 1;

    // On to the jailed validator's slots in the last withheld round and the first paid round, the
    // relay started from its records right before each.
    let mut tip = carried;
    let mut slot = 3;
    let (mut last_withheld_done, mut first_paid_done) = (false, false);
    while !(last_withheld_done && first_paid_done) {
        assert!(slot < 200, "the withheld period ends");
        let round = chain.round_for(slot).number();
        let bytes = if chain.scheduled(slot) == signer {
            if round == last_withheld || round == record.withheld_until {
                let withheld = relay.handle.committed().withheld.clone();
                let scratch = relay.stop_keeping();
                relay = Relay::start_on(&net, scratch, slot);
                assert_eq!(relay.node.restore_path(), RestorePath::FromRecords);
                assert_eq!(relay.handle.committed().withheld, withheld, "slot {slot}");
            }
            let honest = chain.forge(slot, &[], SetHash::Round);
            let bound = bound_on_view(&relay, &signer, &tip);
            let (forged, withheld) =
                forged_on_view(&net, &chain, &relay, (slot, signer), (&tip, &honest));
            assert_eq!(
                id_of(&forged),
                id_of(&honest),
                "slot {slot}: the forger's block is the one the rules expect"
            );
            assert_eq!(
                withheld,
                round < record.withheld_until,
                "slot {slot} round {round}"
            );
            if round == last_withheld {
                assert!(withheld, "slot {slot}: the last withheld round");
                assert_eq!(bound, record.withheld_until, "slot {slot}");
                last_withheld_done = true;
            }
            if round == record.withheld_until {
                assert!(!withheld, "slot {slot}: the first paid round");
                first_paid_done = true;
            }
            chain.apply(forged.clone()).expect("the forger's block");
            forged
        } else {
            chain.accept(slot, &[])
        };
        let before = relay.height();
        relay.hand(slot, &bytes).await;
        assert_eq!(
            relay.height(),
            before + 1,
            "slot {slot}: the node takes the block"
        );
        tip = bytes;
        slot += 1;
    }
    relay.stop();
}
