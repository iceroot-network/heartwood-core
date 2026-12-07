//! The routes of enforced finality over a real node (`docs/spec/api.md` 4.22, 4.23 and 4.27): the
//! enforced mode of `/finality/status`, the stall rule's figures of `/finality/stall` at every tip
//! of a chain that stalls, pauses and recovers, the values of `/finality/configuration`, and the
//! answers of every other route, which are the same bytes on a network that does not enforce
//! finality whether the node supplies the enforced figures or not; `finalized_height` and
//! `finalized` appear on the status, block and transaction answers of an enforcing network only.
//! `/finality/validator` and `/finality/election` (4.24, 4.26) answer, at every tip of a chain
//! that elects a registered validator, the seats, the ranks of the round-start ranking, the check
//! the round's opening block ran (read from the processor's own outcome at that block) and the
//! change it recorded.
//!
//! The node is the blockchain crate's own (a real store and a real node thread taking blocks from
//! the processor); the routes are the relay's, built the way the relay builds its context
//! (`context_of`). The chains are made by the production builders and signed with valid keys. A
//! stall is made by not forging the slots of two of the four validators: no block is altered.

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

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{LATE, Net, Scratch};
use heartwood_api::ApiConfig;
use heartwood_api::ApiContext;
use heartwood_api::seam::{Gateway, PlainRequest};
use heartwood_api::views::{BoxFuture, ChainView, Read as ViewRead};
use heartwood_blockchain::QueueLimits;
use heartwood_blockchain::{
    BlockProcessor, IncomingBlock, Node, NodeConfig, NodeHandle, NodeParts,
};
use heartwood_core::app::announce::Announcements;
use heartwood_core::app::api_views::{ApiStart, NoPeers, ViewParts, context_of};
use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::{Milestones, Network};
use heartwood_database::{ReaderPool, StoredBlock};
use heartwood_finality::set_change::CheckOutcome;
use heartwood_kernel::ManualClock;
use heartwood_primitives::{Address, Hrp};
use heartwood_state::State;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::dpos::{RankedValidator, rank_all_validators};
use heartwood_state::finality::JailView;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_state::machine::Tip;
use heartwood_state::round_state::RoundState;
use heartwood_state::validators::ValidatorSet;
use heartwood_state::validators::ValidatorStatus;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, Rules, SetHash};
use serde_json::{Value, json};

const NETWORK: &str = "devnet";

/// The stall keys of a gate network: the alert after one round, the pause after two.
const STALL_KEYS: &str = r#""finality.stallAlertRounds": 1, "finality.stallPauseRounds": 2,"#;

/// A node on a store of its own, and the relay's API over it.
struct Served {
    node: Node,
    handle: NodeHandle,
    context: Arc<ApiContext>,
    gateway: Gateway,
    /// The same context with a chain view that supplies no finality figures at all.
    base: Gateway,
    _scratch: Scratch,
}

/// A chain view that is another one in every answer but the two finality sources.
struct WithoutSources(Arc<dyn ChainView>);

impl ChainView for WithoutSources {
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
        let start = |without_sources: bool| {
            let context: Arc<ApiContext> = context_of(ApiStart {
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
            if !without_sources {
                return context;
            }
            Arc::new(ApiContext {
                chain: Arc::new(WithoutSources(Arc::clone(&context.chain))),
                config: context.config.clone(),
                network: Arc::clone(&context.network),
                milestones: Arc::clone(&context.milestones),
                software_version: context.software_version.clone(),
                state: Arc::clone(&context.state),
                pool: Arc::clone(&context.pool),
                submitter: Arc::clone(&context.submitter),
                peers: Arc::clone(&context.peers),
                clock: Arc::clone(&context.clock),
            })
        };
        let context = start(false);
        Served {
            gateway: Gateway::new(Arc::clone(&context)),
            base: Gateway::new(start(true)),
            context,
            node,
            handle,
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

    fn stop(self) {
        drop((self.gateway, self.base, self.context));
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

/// The status and the body of `path` with `body` over `gateway`.
async fn ask_with(gateway: &Gateway, path: &str, body: &Value) -> (u16, Vec<u8>) {
    let response = gateway.respond(request(path, body)).await;
    (response.status, response.body)
}

/// The status and the parsed body of `path` over `gateway`.
async fn ask(gateway: &Gateway, path: &str) -> (u16, Value) {
    let (status, body) = ask_with(gateway, path, &identified()).await;
    (
        status,
        serde_json::from_slice(&body).expect("a JSON answer"),
    )
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The `/finality/stall` answer a node of a chain that enforces finality gives at the tip of
/// `state`, without the stamp's time.
fn expected_stall(state: &State) -> Value {
    let stall = state.stall_status().expect("an enforcing chain");
    json!({
        "block_identifier": { "index": state.height(), "hash": hex(state.tip().id.as_bytes()) },
        "enforced": true,
        "level": stall.level.name(),
        "rounds_since_progress": stall.rounds_since_progress,
        "last_finalized_at": stall.last_finalized_at,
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

/// The network of four seats whose first entry is `milestones`.
fn net_of(milestones: Milestones) -> Arc<Net> {
    Arc::new(Net::with_milestones(4, lifted::OTHERS, milestones))
}

/// Forge, apply and feed the block of every slot from the chain's next slot to `last`, but only
/// the slots whose scheduled producer is in `online`.
async fn forge_until(
    served: &Served,
    chain: &mut Lifted<'_>,
    last: u32,
    online: &BTreeSet<Address>,
    mut at_each: impl FnMut(&Lifted<'_>),
) {
    let first = chain.next_slot();
    for slot in first..=last {
        if !online.contains(&chain.scheduled(slot)) {
            continue;
        }
        let bytes = chain.accept(slot, &[]);
        served.feed(&bytes).await;
        at_each(chain);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_supplies_the_enforced_figures_of_its_tip_and_none_without_the_key() {
    let net = net_of(lifted::milestones_enforced_with(1, STALL_KEYS));
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-source");
    let everyone: BTreeSet<Address> = net.validators.iter().map(|v| v.account.address).collect();
    let two: BTreeSet<Address> = everyone.iter().take(2).copied().collect();
    let source = served.context.chain.finality_rules().expect("a source");
    for (last, online) in [(0, &everyone), (11, &two), (19, &everyone)] {
        forge_until(&served, &mut chain, last, online, |_| {}).await;
        let figures = source.enforced_tip().expect("a read").expect("figures");
        assert_eq!(figures.tip, *chain.state.tip());
        assert_eq!(&figures.round, chain.state.round());
        assert_eq!(Some(figures.rules.as_ref()), chain.state.rules());
        assert_eq!(Some(figures.stall), chain.state.stall_status());
    }
    served.stop();
    // A lifted network that does not enforce finality: the node holds no such figures.
    let net = Arc::new(lifted::net());
    let served = Served::start(&net, "fin39-source-lifted");
    let source = served.context.chain.finality_rules().expect("a source");
    assert!(source.enforced_tip().expect("a read").is_none());
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_status_route_answers_enforced_and_null_counters_at_every_tip() {
    let net = net_of(lifted::milestones_enforced(1));
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-status");
    let everyone: BTreeSet<Address> = net.validators.iter().map(|v| v.account.address).collect();
    let mut answers = Vec::new();
    let (status, body) = ask(&served.gateway, "/finality/status").await;
    assert_eq!(status, 200, "{body}");
    answers.push((1, body));
    let mut tips = Vec::new();
    forge_until(&served, &mut chain, 9, &everyone, |chain| {
        tips.push(chain.state.height());
    })
    .await;
    let (status, body) = ask(&served.gateway, "/finality/status").await;
    assert_eq!(status, 200, "{body}");
    answers.push((chain.state.height(), body));
    for (height, body) in answers {
        assert_eq!(body["mode"], "enforced", "at {height}");
        assert_eq!(body["counters"], Value::Null, "at {height}");
        assert_eq!(body["block_identifier"]["index"], height);
    }
    assert_eq!(
        ask(&served.gateway, "/finality/status").await.1["finalized_height"],
        chain.state.finalized_height().expect("a tally")
    );
    assert!(served.handle.shadow_reader().is_none(), "no recorder runs");
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stall_route_follows_ok_stalled_paused_and_ok_again() {
    let net = net_of(lifted::milestones_enforced_with(1, STALL_KEYS));
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-stall");
    let everyone: BTreeSet<Address> = net.validators.iter().map(|v| v.account.address).collect();
    let two: BTreeSet<Address> = everyone.iter().take(2).copied().collect();
    // The genesis tip: the anchor is the last advance.
    let (status, body) = ask(&served.gateway, "/finality/stall").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        without_timestamp(body.clone()),
        expected_stall(&chain.state)
    );
    assert_eq!(
        (
            &body["level"],
            &body["rounds_since_progress"],
            &body["last_finalized_at"]
        ),
        (&json!("ok"), &json!(0), &json!(1))
    );
    // Rounds 1 to 3 with two of the four producers, then every producer for three rounds; the
    // answer is read at every tip.
    let mut levels = Vec::new();
    for (last, online) in [(15, &two), (27, &everyone)] {
        for slot in chain.next_slot()..=last {
            if !online.contains(&chain.scheduled(slot)) {
                continue;
            }
            let bytes = chain.accept(slot, &[]);
            served.feed(&bytes).await;
            let (status, body) = ask(&served.gateway, "/finality/stall").await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(
                without_timestamp(body.clone()),
                expected_stall(&chain.state),
                "at {}",
                chain.state.height()
            );
            let level = body["level"].as_str().expect("a level").to_owned();
            if levels.last() != Some(&level) {
                levels.push(level);
            }
        }
    }
    // The chain stalls, pauses and recovers; once every producer forges again a round can pass
    // before the next advance, which the alert at one round names again.
    assert_eq!(levels[..4], ["ok", "stalled", "paused", "ok"], "{levels:?}");
    assert_eq!(levels.last().map(String::as_str), Some("ok"), "{levels:?}");
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_configuration_route_answers_the_first_entry_s_values() {
    let net = net_of(lifted::milestones_enforced_with(1, STALL_KEYS));
    let served = Served::start(&net, "fin39-configuration");
    let (status, body) = ask(&served.gateway, "/finality/configuration").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        without_timestamp(body),
        json!({
            "block_identifier": { "index": 1, "hash": hex(net.genesis.id.as_bytes()) },
            "rules_from": true, "rules_from_height": 1, "threshold": 3, "implied_vote_reach": 11,
            "seats_per_change": 1, "election_check_rounds": 1, "stall_alert_rounds": 1,
            "stall_pause_rounds": 2, "jail_election_checks": 8, "withheld_rounds": 128
        })
    );
    served.stop();
}

/// The round-start ranking of round `round` opened on `before` (the state after the parent of its
/// opening block): every registered validator by weight, and whether each is active and not jailed.
fn start_ranking(net: &Net, before: &State, round: u32) -> Vec<(RankedValidator, bool)> {
    let params = net.milestones.at(before.height() + 1);
    let rules = VoteWeightRules::from_params(params).expect("vote weight rules");
    let ranked = rank_all_validators(before.ledger(), &rules).expect("a ranking");
    let jail = before.rules().expect("an enforcing chain");
    ranked
        .into_iter()
        .map(|entry| {
            let record = before.ledger().validators().get(&entry.account);
            let eligible = record.is_some_and(|record| record.status == ValidatorStatus::Active)
                && !jail.is_jailed(&entry.account, round);
            (entry, eligible)
        })
        .collect()
}

/// What the round's opening block did, as the processor reported it: whether it ran the check,
/// and the change it recorded with its election height.
#[derive(Clone)]
struct Opening {
    checked: bool,
    change: Option<(u32, Address, Address)>,
    start: Vec<(RankedValidator, bool)>,
}

fn text(address: &Address) -> String {
    address.to_text(Hrp::Tice)
}

/// The `/finality/election` answer at the tip of `state`, whose round was opened as `opening` says,
/// without the stamp's time.
fn expected_election(state: &State, opening: &Opening) -> Value {
    let round = state.round();
    let mut answer = json!({
        "block_identifier": { "index": state.height(), "hash": hex(state.tip().id.as_bytes()) },
        "enforced": true,
        "round": round.number(),
        "checked": opening.checked,
        "sequence": state.set_sequence(),
    });
    if opening.checked {
        let ranking: Vec<Value> = (opening.start.iter())
            .map(|(entry, eligible)| {
                json!({
                    "address": text(&entry.account),
                    "eligible": eligible,
                    "seated": round.seated().contains(&entry.account),
                })
            })
            .collect();
        answer["total_count"] = json!(ranking.len());
        answer["ranking"] = Value::from(ranking);
    }
    answer["change"] = match opening.change {
        Some((height, leaving, entering)) => json!({
            "election_height": height, "leaving": text(&leaving), "entering": text(&entering)
        }),
        None => Value::Null,
    };
    answer
}

/// The jail of `account` at the tip of `state` as `/finality/validator` shows it: the bounds of its
/// last penalty record while the tip's round is below the jail bound, else `None`.
fn jailed_at(state: &State, account: &Address) -> Option<Value> {
    let round = state.round().number();
    let record = state.rules()?.penalty(account).copied()?;
    (round < record.jail_end).then(|| {
        json!({
            "until_round": record.jail_end,
            "withheld_until_round": record.withheld_until,
            "evidence_height": record.evidence_height,
        })
    })
}

/// The `/finality/validator` answer for `account` at the tip of `state`, without the stamp's time.
fn expected_validator(state: &State, opening: &Opening, account: &Address) -> Value {
    let round = state.round();
    let place = |index: Option<usize>| index.map(|index| index + 1);
    let seated_rank = place(round.seated().iter().position(|held| held == account));
    let ranking_rank = place(
        opening
            .start
            .iter()
            .position(|(entry, _)| entry.account == *account),
    );
    let record = state
        .ledger()
        .validators()
        .get(account)
        .expect("registered");
    let pending = state.rules().and_then(|rules| rules.set_change().pending);
    let pending_change = pending.and_then(|change| {
        let role = if change.leaving == *account {
            "leaving"
        } else if change.entering == *account {
            "entering"
        } else {
            return None;
        };
        Some(json!({ "election_height": change.election_height, "role": role }))
    });
    let jailed = jailed_at(state, account);
    json!({
        "block_identifier": { "index": state.height(), "hash": hex(state.tip().id.as_bytes()) },
        "enforced": true,
        "seated": seated_rank.is_some(),
        "seated_rank": seated_rank,
        "ranking_rank": ranking_rank,
        "eligible": record.status == ValidatorStatus::Active && jailed.is_none(),
        "jailed": jailed,
        "pending_change": pending_change,
    })
}

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

/// A legal double sign in `slot`: two blocks of its scheduled producer for that slot from the
/// production builder, each signed once with the producer's key in force (the second carries a
/// transfer the first does not). Neither is applied here; the caller applies the first, never the
/// second. Answers the accused, the two blocks and the `EVIDENCE` of their headers built by the
/// production builder.
fn double_sign(
    net: &Net,
    chain: &Lifted<'_>,
    slot: u32,
) -> (Address, [Vec<u8>; 2], Transaction<Operation>) {
    let accused = chain.scheduled(slot);
    let first = chain.forge(slot, &[], SetHash::Round);
    let second = chain.forge(slot, &[chain.transfer(1, 2, 1)], SetHash::Round);
    assert_ne!(first, second);
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let evidence = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    (accused, [first, second], evidence)
}

/// The jail keys of a short test: a jail of two election checks and a withheld period of four
/// rounds, so that at an election check every round the withholding outlasts the jail.
const SHORT_JAIL: &str = r#""finality.jailElectionChecks": 2, "finality.withheldRounds": 4,"#;

/// The round-start ranking of the tip's round of `chain`, kept up to date block by block.
struct Starts {
    round: u32,
    start: Vec<(RankedValidator, bool)>,
}

impl Starts {
    fn new(net: &Net, chain: &Lifted<'_>) -> Starts {
        Starts {
            round: chain.state.round().number(),
            start: start_ranking(net, &chain.state, chain.state.round().number()),
        }
    }

    /// Apply the block `bytes` to `chain`, feed it to `served` and keep the ranking of the round the
    /// block is in.
    async fn take(&mut self, net: &Net, served: &Served, chain: &mut Lifted<'_>, bytes: Vec<u8>) {
        let before = chain.state.clone();
        chain.apply(bytes.clone()).expect("an accepted block");
        let round = chain.state.round().number();
        if round != self.round {
            self.start = start_ranking(net, &before, round);
            self.round = round;
        }
        served.feed(&bytes).await;
    }

    /// Forge the block of `slot` over `txs` and take it.
    async fn accept(
        &mut self,
        net: &Net,
        served: &Served,
        chain: &mut Lifted<'_>,
        slot: u32,
        txs: &[Transaction<Operation>],
    ) {
        let bytes = chain.forge(slot, txs, SetHash::Round);
        self.take(net, served, chain, bytes).await;
    }

    fn opening(&self) -> Opening {
        Opening {
            checked: false,
            change: None,
            start: self.start.clone(),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_jailed_validator_is_answered_with_its_bounds_while_it_is_jailed() {
    let net = net_of(lifted::milestones_enforced_with(1, SHORT_JAIL));
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-jailed");
    let mut starts = Starts::new(&net, &chain);
    let register = chain.register(0, "extraseat");
    starts
        .accept(&net, &served, &mut chain, 1, &[register])
        .await;
    let slot = chain.next_slot();
    let (accused, [first, _], evidence) = double_sign(&net, &chain, slot);
    starts.take(&net, &served, &mut chain, first).await;
    assert_ne!(
        chain.scheduled(slot + 1),
        accused,
        "another producer carries it"
    );
    starts
        .accept(&net, &served, &mut chain, slot + 1, &[evidence])
        .await;
    let record = (chain.state.rules())
        .and_then(|rules| rules.penalty(&accused).copied())
        .expect("a penalty record");
    assert_eq!(record.evidence_height, chain.state.height());
    let mut request = identified();
    request["validator_identifier"] = json!({ "address": text(&accused) });
    let (mut jailed_seen, mut withheld_only_seen) = (0, 0);
    let mut slot = slot + 2;
    while chain.state.round().number() <= record.withheld_until {
        assert!(slot < 200, "the withheld period ends");
        starts.accept(&net, &served, &mut chain, slot, &[]).await;
        slot += 1;
        let (status, body) = ask_with(&served.gateway, "/finality/validator", &request).await;
        let body: Value = serde_json::from_slice(&body).expect("a JSON answer");
        assert_eq!(status, 200, "{body}");
        let expected = expected_validator(&chain.state, &starts.opening(), &accused);
        assert_eq!(without_timestamp(body), expected, "slot {slot}");
        let round = chain.state.round().number();
        if round < record.jail_end {
            jailed_seen += 1;
            assert_eq!(expected["eligible"], false);
            assert_eq!(expected["jailed"]["until_round"], record.jail_end);
        } else if round < record.withheld_until {
            withheld_only_seen += 1;
            assert_eq!(expected["jailed"], Value::Null);
            assert_eq!(expected["eligible"], true);
        }
    }
    assert!(jailed_seen > 0, "the jail was answered");
    assert!(
        withheld_only_seen > 0,
        "a withheld validator out of jail was answered"
    );
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_validator_and_election_routes_name_the_check_and_its_change_at_cadence_1_and_2() {
    for cadence in [1, 2] {
        let net = net_of(lifted::milestones_enforced(cadence));
        let mut chain = Lifted::new(&net);
        let mut follower = net.genesis_state();
        let served = Served::start(&net, &format!("fin39-election-{cadence}"));
        let mut opening = Opening {
            checked: false,
            change: None,
            start: start_ranking(&net, &follower, 1),
        };
        let register = chain.register(0, "extraseat");
        let newcomer = net.others[0].address;
        let (mut checks, mut recorded, mut pending_seen) = (0, 0, 0);
        for slot in 1..=32 {
            let txs = match slot {
                1 => vec![register.clone()],
                2 => vec![chain.vote(1, "extraseat")],
                _ => Vec::new(),
            };
            let before = follower.clone();
            let bytes = chain.accept(slot, &txs);
            let processed = net
                .process(&mut follower, bytes.clone(), LATE)
                .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
            if let Some(outcome) = &processed.applied.set_change {
                let round = follower.round().number();
                let change = (outcome.check.change())
                    .map(|(leaving, entering)| (follower.height(), leaving, entering));
                opening = Opening {
                    checked: outcome.check != CheckOutcome::NotChecked,
                    change,
                    start: start_ranking(&net, &before, round),
                };
                checks += usize::from(opening.checked);
                recorded += usize::from(change.is_some());
            }
            served.feed(&bytes).await;
            let (status, body) = ask(&served.gateway, "/finality/election").await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(
                without_timestamp(body),
                expected_election(&follower, &opening),
                "cadence {cadence} slot {slot}"
            );
            let mut accounts: Vec<Address> =
                net.validators.iter().map(|v| v.account.address).collect();
            if follower.ledger().validators().get(&newcomer).is_some() {
                accounts.push(newcomer);
            }
            for account in &accounts {
                let mut request = identified();
                request["validator_identifier"] = json!({ "address": text(account) });
                let (status, body) =
                    ask_with(&served.gateway, "/finality/validator", &request).await;
                let body: Value = serde_json::from_slice(&body).expect("a JSON answer");
                assert_eq!(status, 200, "{body}");
                let expected = expected_validator(&follower, &opening, account);
                pending_seen += usize::from(!expected["pending_change"].is_null());
                assert_eq!(
                    without_timestamp(body),
                    expected,
                    "cadence {cadence} slot {slot}"
                );
            }
        }
        assert!(checks >= 2, "cadence {cadence}: {checks} checks");
        assert_eq!(
            recorded, 1,
            "cadence {cadence}: the newcomer is elected once"
        );
        assert!(pending_seen > 0, "a pending change was answered");
        assert!(
            follower.round().seated().contains(&newcomer),
            "the change took effect"
        );
        // A page of the ranking: two entries from the second, the rest counted.
        if expected_election(&follower, &opening)["checked"] == true {
            let mut request = identified();
            request["offset"] = json!(1);
            request["limit"] = json!(2);
            let (_, body) = ask_with(&served.gateway, "/finality/election", &request).await;
            let body: Value = serde_json::from_slice(&body).expect("a JSON answer");
            assert_eq!(body["ranking"].as_array().map(Vec::len), Some(2));
            assert_eq!(body["total_count"], opening.start.len());
            assert_eq!(body["next_offset"], 3);
        }
        served.stop();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resigned_seated_validator_keeps_its_place_in_round_validators() {
    // No election check before round 24: the resigned validator keeps its seat in every round of
    // the chain. A fifth validator lets one of the four resign.
    let net = net_of(lifted::milestones_enforced(24));
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-resigned-seat");
    let resigning = net.validators[3].account.address;
    let mut start = start_ranking(&net, &chain.state, 1);
    let mut answered_resigned = 0;
    let register = chain.register(0, "extraseat");
    for slot in 1..=20 {
        let txs = match slot {
            1 => vec![register.clone()],
            2 => vec![chain.resign(&resigning, ResignKind::Temporary)],
            _ => Vec::new(),
        };
        let before = chain.state.clone();
        let bytes = chain.accept(slot, &txs);
        if chain.state.round().number() != before.round().number() {
            start = start_ranking(&net, &before, chain.state.round().number());
        }
        served.feed(&bytes).await;
        let (status, body) = ask(&served.gateway, "/round/validators").await;
        assert_eq!(status, 200, "slot {slot}: {body}");
        let seats = body["validators"].as_array().expect("a list");
        assert_eq!(seats.len(), chain.state.round().seated().len());
        for (seat, account) in seats.iter().zip(chain.state.round().seated()) {
            assert_eq!(seat["address"], text(account));
            let rank = (start.iter())
                .position(|(entry, _)| entry.account == *account)
                .expect("a seated validator is in the round-start ranking");
            assert_eq!(seat["ranking_rank"], rank + 1, "slot {slot}");
            assert_eq!(
                seat["vote_weight"],
                start[rank].0.weight.units().to_string(),
                "slot {slot}"
            );
            let record = chain
                .state
                .ledger()
                .validators()
                .get(account)
                .expect("a record");
            if record.status != ValidatorStatus::Active && !start[rank].1 {
                answered_resigned += 1;
            }
        }
    }
    assert!(
        answered_resigned > 3,
        "the resigned validator stays seated and is answered"
    );
    served.stop();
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

/// One recorded evidence as the test made it: the two blocks of the double sign, the evidence's
/// id, and the height and id of the block that carried it.
struct Recorded {
    blocks: [Vec<u8>; 2],
    id: [u8; 32],
    height: u32,
    block_id: [u8; 32],
}

/// The order of section 8 of `docs/finality.md` on two header views: the key `(MHPF, MHP, height,
/// block_id)`, the integers as numbers and the block ids bytewise (lowercase hex of one length
/// sorts as its bytes do). Derived here from the views, not read from the evidence object.
fn in_section_8_order(mut views: [Value; 2]) -> [Value; 2] {
    let key = |view: &Value| {
        (
            view["mhpf"].as_u64().expect("an integer"),
            view["mhp"].as_u64().expect("an integer"),
            view["height"].as_u64().expect("an integer"),
            view["block_id"].as_str().expect("a hex id").to_owned(),
        )
    };
    views.sort_by_key(key);
    views
}

/// The `/finality/evidence` entry of `recorded`: `a` is the first and `b` the second of the double
/// sign's two headers in the order of section 8 (`finality.md` 9.1, the 6.2 view form).
fn checked_entry(entry: &Value, recorded: &Recorded) {
    assert_eq!(
        entry["transaction_identifier"],
        json!({ "hash": hex(&recorded.id) })
    );
    assert_eq!(
        entry["block_identifier"],
        json!({ "index": recorded.height, "hash": hex(&recorded.block_id) })
    );
    assert_eq!(entry["kind"], "DoubleForge");
    let [first, second] = in_section_8_order([
        header_view(&recorded.blocks[0]),
        header_view(&recorded.blocks[1]),
    ]);
    assert_ne!(first, second, "two different headers");
    assert_eq!(entry["a"], first, "a is the first of section 8: {entry}");
    assert_eq!(entry["b"], second, "b is the second of section 8: {entry}");
    assert_eq!(entry.as_object().map(serde_json::Map::len), Some(5));
}

/// A legal double sign by the producer of `slot` and its `EVIDENCE`, carried by the producer of
/// the next slot (who must be another validator), both fed to `served`.
async fn record_double_sign(
    net: &Net,
    served: &Served,
    chain: &mut Lifted<'_>,
    slot: u32,
) -> (Address, Recorded) {
    let (accused, [first, second], evidence) = double_sign(net, chain, slot);
    chain.apply(first.clone()).expect("the first block");
    served.feed(&first).await;
    assert_ne!(
        chain.scheduled(slot + 1),
        accused,
        "another producer carries it"
    );
    let id = evidence.id().0;
    let carried = chain.accept(slot + 1, &[evidence]);
    served.feed(&carried).await;
    let recorded = Recorded {
        blocks: [first, second],
        id,
        height: chain.state.height(),
        block_id: *chain.state.tip().id.as_bytes(),
    };
    (accused, recorded)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_evidence_route_lists_the_evidence_against_a_validator_oldest_first() {
    // No validator can enter, so the jailed one keeps its seat and forges again; once its withheld
    // period has ended it double-signs a second time.
    let net = net_of(lifted::milestones_enforced_with(1, SHORT_JAIL));
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-evidence");
    let ask_for = |account: &Address, extra: Value| {
        let mut request = identified();
        request["validator_identifier"] = json!({ "address": text(account) });
        for (member, value) in extra.as_object().expect("an object") {
            request[member] = value.clone();
        }
        request
    };
    let accused = chain.scheduled(1);
    let (status, body) = ask_with(
        &served.gateway,
        "/finality/evidence",
        &ask_for(&accused, json!({})),
    )
    .await;
    let body: Value = serde_json::from_slice(&body).expect("a JSON answer");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (&body["evidence"], &body["total_count"]),
        (&json!([]), &json!(0))
    );
    let (first_accused, first) = record_double_sign(&net, &served, &mut chain, 1).await;
    assert_eq!(first_accused, accused);
    let record = (chain.state.rules())
        .and_then(|rules| rules.penalty(&accused).copied())
        .expect("a record");
    let mut slot = chain.next_slot();
    while chain.state.round().number() <= record.withheld_until
        || chain.scheduled(slot) != accused
        || chain.scheduled(slot + 1) == accused
    {
        assert!(
            slot < 200,
            "the accused forges again after its withheld period"
        );
        chain.accept(slot, &[]);
        served.feed(chain.blocks.last().expect("a block")).await;
        slot = chain.next_slot();
    }
    let (_, second) = record_double_sign(&net, &served, &mut chain, slot).await;
    let (status, body) = ask_with(
        &served.gateway,
        "/finality/evidence",
        &ask_for(&accused, json!({})),
    )
    .await;
    let body: Value = serde_json::from_slice(&body).expect("a JSON answer");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["block_identifier"]["index"], chain.state.height());
    assert_eq!(body["total_count"], 2);
    assert!(body.get("next_offset").is_none(), "{body}");
    let entries = body["evidence"].as_array().expect("a list");
    assert_eq!(entries.len(), 2);
    checked_entry(&entries[0], &first);
    checked_entry(&entries[1], &second);
    // One page at a time.
    let (_, page) = ask_with(
        &served.gateway,
        "/finality/evidence",
        &ask_for(&accused, json!({ "limit": 1 })),
    )
    .await;
    let page: Value = serde_json::from_slice(&page).expect("a JSON answer");
    assert_eq!(
        (page["total_count"].clone(), page["next_offset"].clone()),
        (json!(2), json!(1))
    );
    checked_entry(&page["evidence"][0], &first);
    let (_, page) = ask_with(
        &served.gateway,
        "/finality/evidence",
        &ask_for(&accused, json!({ "offset": 1 })),
    )
    .await;
    let page: Value = serde_json::from_slice(&page).expect("a JSON answer");
    assert!(page.get("next_offset").is_none(), "{page}");
    checked_entry(&page["evidence"][0], &second);
    // Another validator has none.
    let other = (net.validators.iter())
        .map(|v| v.account.address)
        .find(|address| *address != accused)
        .expect("another validator");
    let (status, body) = ask_with(
        &served.gateway,
        "/finality/evidence",
        &ask_for(&other, json!({})),
    )
    .await;
    let body: Value = serde_json::from_slice(&body).expect("a JSON answer");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (&body["evidence"], &body["total_count"]),
        (&json!([]), &json!(0))
    );
    served.stop();
}

/// The routes whose answers must not change on a network that does not enforce finality.
const FROZEN: [&str; 7] = [
    "/network/status",
    "/network/options",
    "/network/configuration",
    "/network/fees",
    "/round/validators",
    "/validator/list",
    "/finality/stall",
];

/// The frozen answers and the two finality routes of a network that does not enforce finality:
/// the same bytes with and without the node's finality figures in the chain view.
async fn frozen_answers_are_unchanged(served: &Served, tip: u32, name: &str) {
    let mut paths: Vec<(String, Value)> = FROZEN
        .iter()
        .map(|path| ((*path).to_owned(), identified()))
        .collect();
    for height in 1..=tip {
        let mut body = identified();
        body["block_identifier"] = json!({ "index": height });
        paths.push(("/block".to_owned(), body));
    }
    for (path, body) in &paths {
        let with = ask_with(&served.gateway, path, body).await;
        let base = ask_with(&served.base, path, body).await;
        assert_eq!(with.0, base.0, "{name} {path}");
        assert_eq!(
            String::from_utf8_lossy(&with.1),
            String::from_utf8_lossy(&base.1),
            "{name} {path}"
        );
    }
    // No finalized member on such a network.
    let (_, body) = ask(&served.gateway, "/network/status").await;
    assert!(body["metadata"].get("finalized_height").is_none(), "{body}");
    let mut request = identified();
    request["block_identifier"] = json!({ "index": tip });
    let (_, block) = ask_with(&served.gateway, "/block", &request).await;
    let block: Value = serde_json::from_slice(&block).expect("a JSON answer");
    assert!(
        block["block"]["metadata"].get("finalized").is_none(),
        "{block}"
    );
    for transaction in block["block"]["transactions"].as_array().expect("a list") {
        assert!(transaction["metadata"].get("finalized").is_none());
    }
    for path in ["/finality/stall", "/finality/election"] {
        let (status, body) = ask(&served.gateway, path).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["enforced"], false);
        assert_eq!(body.as_object().map(serde_json::Map::len), Some(3));
    }
    let validators = served.context.chain.validators();
    let record = validators.iter().next().expect("a validator");
    let mut request = identified();
    request["validator_identifier"] = json!({ "name": record.name.as_str() });
    let with = ask_with(&served.gateway, "/finality/validator", &request).await;
    let base = ask_with(&served.base, "/finality/validator", &request).await;
    assert_eq!(with, base, "{name}");
    let body: Value = serde_json::from_slice(&with.1).expect("a JSON answer");
    assert_eq!((with.0, &body["enforced"]), (200, &json!(false)), "{body}");
    assert_eq!(body.as_object().map(serde_json::Map::len), Some(3));
    let with = ask_with(&served.gateway, "/finality/evidence", &request).await;
    let base = ask_with(&served.base, "/finality/evidence", &request).await;
    assert_eq!(with, base, "{name}");
    let body: Value = serde_json::from_slice(&with.1).expect("a JSON answer");
    assert_eq!(with.0, 200, "{body}");
    assert_eq!(
        (&body["evidence"], &body["total_count"]),
        (&json!([]), &json!(0))
    );
    assert_eq!(body.as_object().map(serde_json::Map::len), Some(4));
    let (_, body) = ask(&served.gateway, "/finality/configuration").await;
    assert_eq!(
        (&body["rules_from"], &body["rules_from_height"]),
        (&json!(false), &Value::Null)
    );
    assert_eq!(body.as_object().map(serde_json::Map::len), Some(4));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_other_answer_is_byte_identical_on_a_lifted_chain_without_the_key() {
    let net = Arc::new(lifted::net());
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-frozen-lifted");
    let everyone: BTreeSet<Address> = net.validators.iter().map(|v| v.account.address).collect();
    forge_until(&served, &mut chain, 6, &everyone, |_| {}).await;
    frozen_answers_are_unchanged(&served, chain.state.height(), "lifted").await;
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_other_answer_is_byte_identical_on_a_plain_chain() {
    let net = Arc::new(Net::new(3, 4, common::Limits::default()));
    let mut state = net.genesis_state();
    let blocks = net.grow(&mut state, 4);
    let served = Served::start(&net, "fin39-frozen-plain");
    for bytes in &blocks {
        served.feed(bytes).await;
    }
    frozen_answers_are_unchanged(&served, state.height(), "plain").await;
    served.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_finalized_members_appear_only_where_finality_is_enforced() {
    let net = net_of(lifted::milestones_enforced(1));
    let mut chain = Lifted::new(&net);
    let served = Served::start(&net, "fin39-finalized");
    // Twelve blocks, each carrying one transfer, forged by every producer.
    let first = chain.next_slot();
    for slot in first..first + 12 {
        let transfer = chain.transfer(0, 1, 1_000_000_000_000_000_000);
        let bytes = chain.accept(slot, &[transfer]);
        served.feed(&bytes).await;
    }
    let tip = chain.state.height();
    let finalized = chain.state.finalized_height().expect("a tally");
    assert!(
        1 < finalized && finalized < tip,
        "part of the chain is final"
    );
    let (status, body) = ask(&served.gateway, "/network/status").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["metadata"]["finalized_height"], finalized);
    for height in 1..=tip {
        let mut request = identified();
        request["block_identifier"] = json!({ "index": height });
        let (status, body) = ask_with(&served.gateway, "/block", &request).await;
        let body: Value = serde_json::from_slice(&body).expect("a JSON answer");
        assert_eq!(status, 200, "{body}");
        let block = &body["block"];
        assert_eq!(
            block["metadata"]["finalized"],
            height <= finalized,
            "at {height}"
        );
        let names: Vec<&String> = block["metadata"]
            .as_object()
            .expect("an object")
            .keys()
            .collect();
        let at = names
            .iter()
            .position(|name| *name == "finalized")
            .expect("a member");
        assert_eq!(names[at - 1], "confirmations");
        for transaction in block["transactions"].as_array().expect("a list") {
            let metadata = &transaction["metadata"];
            if metadata["kind"] == "transaction" {
                assert_eq!(metadata["finalized"], height <= finalized, "at {height}");
                let mut request = identified();
                request["block_identifier"] = block["block_identifier"].clone();
                request["transaction_identifier"] = transaction["transaction_identifier"].clone();
                let (status, one) = ask_with(&served.gateway, "/block/transaction", &request).await;
                let one: Value = serde_json::from_slice(&one).expect("a JSON answer");
                assert_eq!(status, 200, "{one}");
                assert_eq!(
                    one["transaction"]["metadata"]["finalized"],
                    height <= finalized
                );
            } else {
                assert!(metadata.get("finalized").is_none(), "the block-level entry");
            }
        }
    }
    // A chain view that supplies no tally cannot answer them on this network.
    let (status, body) = ask(&served.base, "/network/status").await;
    assert_eq!((status, &body["message"]), (503, &json!("unavailable")));
    served.stop();
}
