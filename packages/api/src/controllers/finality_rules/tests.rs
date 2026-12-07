//! The routes `/finality/stall`, `/finality/validator`, `/finality/evidence`, `/finality/election`
//! and `/finality/configuration` over a fake source of the node's figures: plain values
//! (addresses, weights and counts), no block, no key and no signature.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use heartwood_crypto::blocks::BlockId;
use heartwood_database::records::StoredBlock;
use heartwood_primitives::{Address, Amount, Hrp, Name};
use heartwood_state::dpos::RankedValidator;
use heartwood_state::finality::RulesState;
use heartwood_state::finality::penalties::FinalityParams;
use heartwood_state::finality::stall::{Level, StallStatus};
use heartwood_state::machine::Tip;
use heartwood_state::round_state::RoundState;
use heartwood_state::validators::ValidatorSet;
use serde_json::{Value, json};

use super::{
    CONFIGURATION_MEMBERS, ELECTION_MEMBERS, EVIDENCE_MEMBERS, STALL_MEMBERS, VALIDATOR_MEMBERS,
    Window,
};
use crate::routes::{Method, ROUTES, Route};
use crate::seam::{Gateway, PlainRequest};
use crate::server::ApiConfig;
use crate::testkit::{NETWORK, OneBlockChain, context_over, plain_milestones};
use crate::text::address_text;
use crate::views::{
    BoxFuture, ChainView, EnforcedTip, FinalityRulesSource, Read, StartRanking, ViewError,
};

/// The rules state after the genesis block of round 1, with nothing recorded.
fn fresh_rules() -> RulesState {
    RulesState::fresh(FinalityParams::iceroot(), 1, [].iter())
}

/// The tip of the fake chain.
fn tip() -> Tip {
    Tip {
        height: 300,
        id: BlockId::from_bytes([9; 32]),
        timestamp: 2400,
    }
}

/// What the fake source answers.
enum Reading {
    Figures(StallStatus, Tip),
    Whole(Box<EnforcedTip>),
    Nothing,
    Stopped,
}

impl FinalityRulesSource for Reading {
    fn enforced_tip(&self) -> Read<Option<EnforcedTip>> {
        match self {
            Reading::Figures(stall, at) => Ok(Some(EnforcedTip {
                tip: *at,
                round: OneBlockChain::new().round(),
                rules: Arc::new(fresh_rules()),
                stall: *stall,
                validators: OneBlockChain::new().validators(),
                start: None,
                finalized_height: 1,
            })),
            Reading::Whole(figures) => Ok(Some((**figures).clone())),
            Reading::Nothing => Ok(None),
            Reading::Stopped => Err(ViewError::Stopped),
        }
    }
}

/// A chain that holds one block, reports [`tip`] and supplies a source or none.
struct Chain {
    inner: OneBlockChain,
    source: Option<Reading>,
}

impl ChainView for Chain {
    fn tip(&self) -> Tip {
        tip()
    }
    fn round(&self) -> RoundState {
        self.inner.round()
    }
    fn validators(&self) -> Arc<ValidatorSet> {
        self.inner.validators()
    }
    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        self.inner.block_at(height)
    }
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        self.inner.block_by_id(id)
    }
    fn finality_rules(&self) -> Option<&dyn FinalityRulesSource> {
        self.source
            .as_ref()
            .map(|source| source as &dyn FinalityRulesSource)
    }
}

fn gateway(source: Option<Reading>, milestones: &Value) -> Gateway {
    let chain = Chain {
        inner: OneBlockChain::new(),
        source,
    };
    let config = ApiConfig::new(([127, 0, 0, 1], 0).into());
    Gateway::new(context_over(config, Arc::new(chain), milestones))
}

fn post(target: &str, body: &Value) -> PlainRequest {
    PlainRequest {
        method: "POST".into(),
        target: target.into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
        client: SocketAddr::from(([203, 0, 113, 7], 4000)),
    }
}

fn identified() -> Value {
    json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } })
}

async fn ask(gateway: &Gateway, path: &str) -> (u16, Value) {
    ask_with(gateway, path, &json!({})).await
}

/// The status and the parsed body of `path` with the members of `extra` beside the network.
async fn ask_with(gateway: &Gateway, path: &str, extra: &Value) -> (u16, Value) {
    let mut body = identified();
    for (member, value) in extra.as_object().expect("an object") {
        body[member] = value.clone();
    }
    let response = gateway.respond(post(&format!("/api{path}"), &body)).await;
    let parsed = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (response.status, parsed)
}

/// The first entry of a network of 53 seats that enforces finality, with `extra` keys.
fn enforcing(extra: &Value) -> Value {
    let mut entry = json!({
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true
    });
    for (key, value) in extra.as_object().expect("an object") {
        entry[key] = value.clone();
    }
    json!({ "milestones": [entry] })
}

/// The first entry of a lifted network that does not enforce finality.
fn lifted() -> Value {
    json!({"milestones": [{
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true
    }]})
}

fn stall(level: Level, rounds: u32, last: u32) -> StallStatus {
    StallStatus {
        level,
        rounds_since_progress: rounds,
        last_finalized_at: last,
    }
}

fn stamp_of(body: &Value) -> (Value, Value) {
    (body["block_identifier"].clone(), body["timestamp"].clone())
}

#[tokio::test(flavor = "current_thread")]
async fn a_network_that_does_not_enforce_answers_enforced_false_and_nothing_else() {
    for milestones in [plain_milestones(), lifted()] {
        // A source that holds figures is not read: the network decides.
        let figures = Reading::Figures(stall(Level::Ok, 0, 1), tip());
        for source in [None, Some(figures)] {
            let gateway = gateway(source, &milestones);
            let (status, body) = ask(&gateway, "/finality/stall").await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(body["enforced"], false);
            assert_eq!(body["block_identifier"]["index"], 300);
            assert_eq!(
                body.as_object().map(serde_json::Map::len),
                Some(3),
                "{body}"
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_stall_route_answers_the_level_names_of_the_rule() {
    for (level, name, rounds, last) in [
        (Level::Ok, "ok", 0, 1),
        (Level::Stalled, "stalled", 1, 9),
        (Level::Paused, "paused", 7, 9),
    ] {
        let source = Reading::Figures(stall(level, rounds, last), tip());
        let gateway = gateway(Some(source), &enforcing(&json!({})));
        let (status, body) = ask(&gateway, "/finality/stall").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["enforced"], true);
        assert_eq!(body["level"], name);
        assert_eq!(body["rounds_since_progress"], rounds);
        assert_eq!(body["last_finalized_at"], last);
        assert_eq!(
            body.as_object().map(serde_json::Map::len),
            Some(STALL_MEMBERS.len() + 2)
        );
        let names: Vec<&String> = body.as_object().expect("an object").keys().collect();
        for member in STALL_MEMBERS {
            assert!(names.iter().any(|name| *name == member), "{member}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn on_an_enforcing_network_no_source_another_tip_or_a_stopped_node_is_unavailable() {
    let other = Tip {
        height: 299,
        ..tip()
    };
    for source in [
        None,
        Some(Reading::Nothing),
        Some(Reading::Stopped),
        Some(Reading::Figures(stall(Level::Ok, 0, 1), other)),
    ] {
        let gateway = gateway(source, &enforcing(&json!({})));
        let (status, body) = ask(&gateway, "/finality/stall").await;
        assert_eq!((status, &body["message"]), (503, &json!("unavailable")));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_configuration_route_lists_eight_values_only_where_enforced() {
    for milestones in [plain_milestones(), lifted()] {
        let (status, body) = ask(&gateway(None, &milestones), "/finality/configuration").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["rules_from"], false);
        assert_eq!(body["rules_from_height"], Value::Null);
        assert_eq!(
            body.as_object().map(serde_json::Map::len),
            Some(4),
            "{body}"
        );
    }
    // The defaults of the first entry, and the tally's constants at 53 seats.
    let (status, body) = ask(
        &gateway(None, &enforcing(&json!({}))),
        "/finality/configuration",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (stamp, time) = stamp_of(&body);
    assert_eq!(stamp["index"], 300);
    assert!(time.is_u64());
    let mut expected = json!({
        "rules_from": true, "rules_from_height": 1, "threshold": 36, "implied_vote_reach": 158,
        "seats_per_change": 1, "election_check_rounds": 24, "stall_alert_rounds": 4,
        "stall_pause_rounds": 24, "jail_election_checks": 8, "withheld_rounds": 128
    });
    let mut values = body.clone();
    for member in ["block_identifier", "timestamp"] {
        values.as_object_mut().expect("an object").remove(member);
    }
    assert_eq!(values, expected);
    let names: Vec<String> = body
        .as_object()
        .expect("an object")
        .keys()
        .filter(|name| *name != "block_identifier" && *name != "timestamp")
        .cloned()
        .collect();
    assert_eq!(names, CONFIGURATION_MEMBERS);
    // The values a gate network writes in its first entry.
    let written = json!({
        "finality.electionCheckRounds": 1, "finality.stallAlertRounds": 1,
        "finality.stallPauseRounds": 2, "finality.jailElectionChecks": 3,
        "finality.withheldRounds": 5
    });
    let (_, body) = ask(
        &gateway(None, &enforcing(&written)),
        "/finality/configuration",
    )
    .await;
    for (member, value) in [
        ("election_check_rounds", 1),
        ("stall_alert_rounds", 1),
        ("stall_pause_rounds", 2),
        ("jail_election_checks", 3),
        ("withheld_rounds", 5),
    ] {
        expected[member] = json!(value);
    }
    for member in &CONFIGURATION_MEMBERS {
        assert_eq!(body[member], expected[member], "{member}");
    }
}

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

/// The figures of the tip of round `number` seated by accounts 1 to 4 (which produced `produced`
/// blocks of it), with a round-start ranking of round `start_round` of accounts 6, 1, 5, 2, 3, 4
/// and 7, of which 5 and 7 are not eligible; `None` holds no ranking.
fn figures(number: u32, produced: u32, start_round: Option<u32>) -> EnforcedTip {
    let seated: Vec<Address> = (1..=4).map(address).collect();
    let produced = BTreeMap::from([(address(1), produced)]);
    let ranked: Vec<RankedValidator> = [6, 1, 5, 2, 3, 4, 7]
        .into_iter()
        .zip((1..=7u128).rev())
        .map(|(byte, weight)| RankedValidator {
            account: address(byte),
            name: Name::from_bytes(format!("valid{}", char::from(b'a' + byte)).as_bytes())
                .expect("a name"),
            weight: Amount::new(weight),
        })
        .collect();
    let eligible = ranked
        .iter()
        .map(|entry| ![address(5), address(7)].contains(&entry.account))
        .collect::<Vec<bool>>();
    EnforcedTip {
        tip: tip(),
        round: RoundState::from_parts(number, seated.clone(), seated, produced),
        rules: Arc::new(fresh_rules()),
        stall: stall(Level::Ok, 0, 1),
        validators: OneBlockChain::new().validators(),
        start: start_round.map(|round| StartRanking {
            round,
            ranked: ranked.into(),
            eligible: eligible.into(),
        }),
        finalized_height: 1,
    }
}

fn whole(figures: EnforcedTip) -> Option<Reading> {
    Some(Reading::Whole(Box::new(figures)))
}

/// The names of an answer's members beyond the stamp, in order.
fn members(body: &Value) -> Vec<String> {
    body.as_object()
        .expect("an object")
        .keys()
        .filter(|name| *name != "block_identifier" && *name != "timestamp")
        .cloned()
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn the_validator_and_election_routes_answer_enforced_false_where_not_enforced() {
    let unknown = json!({ "validator_identifier": { "name": "nobodyatall" } });
    for milestones in [plain_milestones(), lifted()] {
        for source in [None, whole(figures(4, 3, Some(4)))] {
            let gateway = gateway(source, &milestones);
            let (status, body) = ask(&gateway, "/finality/election").await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(members(&body), ["enforced"]);
            assert_eq!(body["enforced"], false);
            assert_eq!(body["block_identifier"]["index"], 300);
            // The page is judged on every network.
            let (status, body) =
                ask_with(&gateway, "/finality/election", &json!({ "limit": 0 })).await;
            assert_eq!(status, 400, "{body}");
            assert_eq!(body["details"]["refusal"], "bad_number", "{body}");
            let (_, body) = ask_with(&gateway, "/finality/validator", &unknown).await;
            assert_eq!(body["message"], "validator_not_found", "{body}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_unknown_validator_is_validator_not_found_where_finality_is_enforced() {
    let gateway = gateway(whole(figures(4, 3, Some(4))), &enforcing(&json!({})));
    for identifier in [
        json!({ "name": "nobodyatall" }),
        json!({ "address": address_text(&address(9), Hrp::Tice) }),
    ] {
        let extra = json!({ "validator_identifier": identifier });
        let (_, body) = ask_with(&gateway, "/finality/validator", &extra).await;
        assert_eq!(body["message"], "validator_not_found", "{body}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_election_ranking_pages_with_total_count_and_next_offset() {
    let cadence = json!({ "finality.electionCheckRounds": 2 });
    let gateway = gateway(whole(figures(4, 3, Some(4))), &enforcing(&cadence));
    let (status, body) = ask_with(&gateway, "/finality/election", &json!({ "limit": 3 })).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(members(&body), ELECTION_MEMBERS);
    assert_eq!(
        (&body["round"], &body["checked"], &body["sequence"]),
        (&json!(4), &json!(true), &json!(0))
    );
    let entry = |byte: u8, eligible: bool, seated: bool| json!({ "address": address_text(&address(byte), Hrp::Tice), "eligible": eligible, "seated": seated });
    assert_eq!(
        body["ranking"],
        json!([
            entry(6, true, false),
            entry(1, true, true),
            entry(5, false, false)
        ])
    );
    assert_eq!(
        (&body["total_count"], &body["next_offset"]),
        (&json!(7), &json!(3))
    );
    assert_eq!(body["change"], Value::Null);
    let last = json!({ "offset": 6, "limit": 3 });
    let (_, body) = ask_with(&gateway, "/finality/election", &last).await;
    assert_eq!(body["ranking"], json!([entry(7, false, false)]));
    assert_eq!(body["total_count"], 7);
    assert!(body.get("next_offset").is_none(), "{body}");
    let past = json!({ "offset": 9 });
    let (_, body) = ask_with(&gateway, "/finality/election", &past).await;
    assert_eq!(
        (&body["ranking"], &body["total_count"]),
        (&json!([]), &json!(7))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn checked_is_derived_from_the_cadence_and_the_round() {
    let cadence = json!({ "finality.electionCheckRounds": 2 });
    // The first round runs no check (the genesis block opens it); round 3 is not a multiple of 2.
    for number in [1, 3] {
        let gateway = gateway(
            whole(figures(number, 2, Some(number))),
            &enforcing(&cadence),
        );
        let (status, body) = ask(&gateway, "/finality/election").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["checked"], false, "round {number}");
        assert_eq!(
            members(&body),
            ["enforced", "round", "checked", "sequence", "change"],
            "no ranking when no check ran"
        );
    }
    // A round with no check needs no ranking of its start.
    let unranked = gateway(whole(figures(3, 2, None)), &enforcing(&cadence));
    assert_eq!(ask(&unranked, "/finality/election").await.0, 200);
    // At a cadence of one every round above the first is checked.
    let every = json!({ "finality.electionCheckRounds": 1 });
    for number in [2, 3] {
        let gateway = gateway(whole(figures(number, 2, Some(number))), &enforcing(&every));
        let (_, body) = ask(&gateway, "/finality/election").await;
        assert_eq!(body["checked"], true, "round {number}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_checked_round_without_its_own_round_start_ranking_is_unavailable() {
    let cadence = json!({ "finality.electionCheckRounds": 2 });
    for start in [None, Some(2)] {
        let gateway = gateway(whole(figures(4, 3, start)), &enforcing(&cadence));
        let (status, body) = ask(&gateway, "/finality/election").await;
        assert_eq!((status, &body["message"]), (503, &json!("unavailable")));
    }
    let other = EnforcedTip {
        tip: Tip {
            height: 299,
            ..tip()
        },
        ..figures(4, 3, Some(4))
    };
    let unknown = json!({ "validator_identifier": { "name": "nobodyatall" } });
    for (path, extra) in [
        ("/finality/election", json!({})),
        ("/finality/validator", unknown),
    ] {
        let gateway = gateway(whole(other.clone()), &enforcing(&cadence));
        let (status, body) = ask_with(&gateway, path, &extra).await;
        assert_eq!(
            (status, &body["message"]),
            (503, &json!("unavailable")),
            "{path}"
        );
    }
}

/// A chain whose tip moves on at every read: a block is committed between any two reads.
struct MovingChain {
    inner: OneBlockChain,
    reads: AtomicU32,
    source: Reading,
}

impl ChainView for MovingChain {
    fn tip(&self) -> Tip {
        let read = self.reads.fetch_add(1, Ordering::Relaxed);
        Tip {
            height: tip().height.saturating_add(read).saturating_add(1),
            ..tip()
        }
    }
    fn round(&self) -> RoundState {
        self.inner.round()
    }
    fn validators(&self) -> Arc<ValidatorSet> {
        self.inner.validators()
    }
    fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        self.inner.block_at(height)
    }
    fn block_by_id(&self, id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
        self.inner.block_by_id(id)
    }
    fn finality_rules(&self) -> Option<&dyn FinalityRulesSource> {
        Some(&self.source)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_status_and_block_answers_read_the_tip_and_the_tally_at_once_where_enforced() {
    let chain = MovingChain {
        inner: OneBlockChain::new(),
        reads: AtomicU32::new(0),
        source: Reading::Whole(Box::new(EnforcedTip {
            finalized_height: 1,
            ..figures(4, 3, Some(4))
        })),
    };
    let config = ApiConfig::new(([127, 0, 0, 1], 0).into());
    let gateway = Gateway::new(context_over(
        config,
        Arc::new(chain),
        &enforcing(&json!({})),
    ));
    let (status, body) = ask(&gateway, "/network/status").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["current_block_identifier"]["index"], 300);
    assert_eq!(body["metadata"]["finalized_height"], 1);
    let block = json!({ "block_identifier": { "index": 1 } });
    let (status, body) = ask_with(&gateway, "/block", &block).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["block"]["metadata"]["confirmations"], 300, "{body}");
    assert_eq!(body["block"]["metadata"]["finalized"], true, "{body}");
    // The block's own id names its block-level transaction; the block credits nothing, so the
    // answer is that no such transaction exists, never that the node's figures are unavailable.
    let id = "07".repeat(32);
    let transaction = json!({
        "block_identifier": { "index": 1, "hash": id },
        "transaction_identifier": { "hash": id }
    });
    let (status, body) = ask_with(&gateway, "/block/transaction", &transaction).await;
    assert_ne!(status, 503, "{body}");
    assert_eq!(body["message"], "transaction_not_found", "{body}");
}

#[test]
fn the_validator_and_election_routes_are_posts_of_the_relay() {
    let validator = ROUTES
        .iter()
        .find(|spec| spec.path == "/finality/validator")
        .expect("a route");
    assert_eq!(
        (validator.method, validator.route),
        (Method::Post, Route::FinalityValidator)
    );
    assert_eq!(
        validator.allowed,
        ["network_identifier", "validator_identifier"]
    );
    assert_eq!(
        validator.required,
        ["network_identifier", "validator_identifier"]
    );
    let election = ROUTES
        .iter()
        .find(|spec| spec.path == "/finality/election")
        .expect("a route");
    assert_eq!(
        (election.method, election.route),
        (Method::Post, Route::FinalityElection)
    );
    assert_eq!(election.allowed, ["network_identifier", "offset", "limit"]);
    assert_eq!(election.required, ["network_identifier"]);
    assert!(validator.network && election.network);
}

#[tokio::test(flavor = "current_thread")]
async fn the_evidence_route_judges_the_validator_and_the_page_on_every_network() {
    let unknown = json!({ "validator_identifier": { "name": "nobodyatall" } });
    let paged = json!({ "validator_identifier": { "name": "nobodyatall" }, "limit": 0 });
    for milestones in [plain_milestones(), lifted(), enforcing(&json!({}))] {
        let gateway = gateway(whole(figures(4, 3, Some(4))), &milestones);
        let (status, body) = ask_with(&gateway, "/finality/evidence", &unknown).await;
        assert_eq!(status, 404, "{body}");
        assert_eq!(body["message"], "validator_not_found", "{body}");
        let (status, body) = ask_with(&gateway, "/finality/evidence", &paged).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["details"]["refusal"], "bad_number", "{body}");
        let (status, body) = ask(&gateway, "/finality/evidence").await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["details"]["refusal"], "missing_field", "{body}");
    }
}

#[test]
fn the_evidence_window_keeps_the_page_asked_for_and_counts_the_rest() {
    use crate::request::Paging;
    let scan = |offset: u64, limit: u64, entries: usize| {
        let mut window = Window::of(&Paging { offset, limit });
        for n in 0..entries {
            window.push(json!(n));
        }
        (window.kept, window.seen)
    };
    // A page in the middle, a short last page, a page past the end, and the whole list: the count
    // is the list's whatever the page, and only the page's entries are kept.
    assert_eq!(scan(2, 3, 10), (vec![json!(2), json!(3), json!(4)], 10));
    assert_eq!(scan(8, 5, 10), (vec![json!(8), json!(9)], 10));
    assert_eq!(scan(40, 5, 10), (Vec::new(), 10));
    assert_eq!(scan(0, 100, 4).0.len(), 4);
    assert_eq!(scan(0, 1, 100_000), (vec![json!(0)], 100_000));
    assert_eq!(scan(0, 5, 0), (Vec::new(), 0));
    // As the whole list paged by `window` would give.
    let paging = Paging {
        offset: 3,
        limit: 4,
    };
    let (from, to) = paging.window(9);
    let whole: Vec<_> = (0..9).map(|n| json!(n)).collect();
    assert_eq!(scan(3, 4, 9).0, whole[from..to]);
}

#[test]
fn the_evidence_route_is_a_paged_post_of_the_relay_for_one_validator() {
    let spec = ROUTES
        .iter()
        .find(|spec| spec.path == "/finality/evidence")
        .expect("a route");
    assert_eq!(
        (spec.method, spec.route),
        (Method::Post, Route::FinalityEvidence)
    );
    assert_eq!(
        spec.allowed,
        [
            "network_identifier",
            "validator_identifier",
            "offset",
            "limit"
        ]
    );
    assert_eq!(
        spec.required,
        ["network_identifier", "validator_identifier"]
    );
    assert!(spec.network);
}

#[test]
fn the_two_routes_are_posts_of_the_relay_that_name_the_network() {
    for (path, route) in [
        ("/finality/stall", Route::FinalityStall),
        ("/finality/configuration", Route::FinalityConfiguration),
    ] {
        let spec = ROUTES
            .iter()
            .find(|spec| spec.path == path)
            .expect("a route");
        assert_eq!(spec.method, Method::Post);
        assert_eq!(spec.route, route);
        assert_eq!(spec.allowed, ["network_identifier"]);
        assert_eq!(spec.required, ["network_identifier"]);
        assert!(spec.network);
    }
}

/// The OpenAPI document describes the members each controller writes.
#[test]
fn the_openapi_document_lists_the_members_of_each_answer() {
    let document: Value = serde_json::from_str(include_str!("../../../assets/api.json"))
        .expect("the document is JSON");
    for (schema, members) in [
        ("FinalityStallResponse", STALL_MEMBERS.as_slice()),
        ("FinalityValidatorResponse", VALIDATOR_MEMBERS.as_slice()),
        ("FinalityEvidenceResponse", EVIDENCE_MEMBERS.as_slice()),
        ("FinalityElectionResponse", ELECTION_MEMBERS.as_slice()),
        (
            "FinalityConfigurationResponse",
            CONFIGURATION_MEMBERS.as_slice(),
        ),
    ] {
        let mut listed: Vec<&str> = document["components"]["schemas"][schema]["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .map(String::as_str)
            .filter(|name| *name != "block_identifier" && *name != "timestamp")
            .collect();
        let mut written = members.to_vec();
        listed.sort_unstable();
        written.sort_unstable();
        assert_eq!(listed, written, "{schema}");
    }
    for path in [
        "/finality/stall",
        "/finality/validator",
        "/finality/evidence",
        "/finality/election",
        "/finality/configuration",
    ] {
        assert_eq!(
            document["paths"][path]["post"]["tags"],
            json!(["Finality"]),
            "{path}"
        );
    }
}

/// Stored `EVIDENCE` rows, each at its own height, and a count of the blocks read to decode them.
mod cost {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use heartwood_crypto::blocks::{BlockHeader, BlockWitness, HEADER_VERSION_1, header_id};
    use heartwood_crypto::transactions::TxRules;
    use heartwood_crypto::transactions::builders::evidence_transaction;
    use heartwood_database::records::BlockRow;
    use heartwood_primitives::mldsa::MlDsaSeed;
    use heartwood_primitives::{
        AnySecretKey, ChainIdentity, SigningContext, SigningScope, SigningTag, sign,
    };
    use heartwood_state::finality::penalties::{Evidence, SignedHeader};
    use heartwood_state::validators::ValidatorRecord;

    use super::*;
    use crate::testkit::{EmptyState, context_over_state};
    use crate::views::{EvidencePage, EvidencePlace, EvidenceRow, StateView};

    fn header(producer: [u8; 32], content: u8) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION_1,
            timestamp: 43,
            height: 6,
            previous_block: [0x11; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [content; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer,
            max_height_previously_forged: 5,
            max_height_prevoted: 1,
            validator_set_hash: [0x33; 32],
        }
    }

    /// The state: the rows, paged as the node pages them.
    struct Ledger {
        rows: Vec<EvidenceRow>,
        inner: EmptyState,
    }

    impl StateView for Ledger {
        fn account(
            &self,
            address: Address,
        ) -> BoxFuture<'_, Read<Option<heartwood_state::accounts::Account>>> {
            self.inner.account(address)
        }
        fn name(
            &self,
            name: Name,
        ) -> BoxFuture<'_, Read<Option<heartwood_state::names::NameRecord>>> {
            self.inner.name(name)
        }
        fn assets(&self) -> BoxFuture<'_, Read<Vec<heartwood_primitives::AssetId>>> {
            self.inner.assets()
        }
        fn supply(
            &self,
            asset: heartwood_primitives::AssetId,
        ) -> BoxFuture<'_, Read<Option<heartwood_state::supply::SupplyCounters>>> {
            self.inner.supply(asset)
        }
        fn voters(
            &self,
            name: Name,
            offset: usize,
            limit: usize,
        ) -> BoxFuture<'_, Read<crate::views::VoterPage>> {
            self.inner.voters(name, offset, limit)
        }
        fn ranking(&self) -> BoxFuture<'_, Read<Arc<crate::views::Ranking>>> {
            self.inner.ranking()
        }
        fn attestation(
            &self,
            account: Address,
        ) -> BoxFuture<'_, Read<Option<heartwood_pool::VersionEntry>>> {
            self.inner.attestation(account)
        }
        fn evidence_rows(
            &self,
            after: Option<EvidencePlace>,
            limit: usize,
        ) -> BoxFuture<'_, Read<EvidencePage>> {
            let from = after.map_or(0, |place| place.height as usize - 1);
            let rows: Vec<EvidenceRow> = self.rows.iter().skip(from).take(limit).cloned().collect();
            let next = (from + rows.len() < self.rows.len()).then(|| EvidencePlace {
                height: rows.last().map_or(0, |row| row.height),
                sequence: 0,
            });
            Box::pin(async move { Ok(EvidencePage { rows, next }) })
        }
    }

    /// A chain with a block at every height, a count of the block reads and two validators.
    struct Counting {
        validators: Arc<ValidatorSet>,
        reads: Arc<AtomicUsize>,
    }

    impl ChainView for Counting {
        fn tip(&self) -> Tip {
            tip()
        }
        fn round(&self) -> RoundState {
            RoundState::new()
        }
        fn validators(&self) -> Arc<ValidatorSet> {
            Arc::clone(&self.validators)
        }
        fn block_at(&self, height: u32) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let row = BlockRow {
                height,
                id: [7; 32],
                version: 1,
                timestamp: 43,
                previous_block: [0; 32],
                number_of_transactions: 1,
                total_fee: 0,
                reward: 0,
                payload_length: 0,
                payload_root: [0; 32],
                witness_root: [0; 32],
                economics_hash: [0; 32],
                producer: [0; 32],
                max_height_previously_forged: 0,
                max_height_prevoted: 0,
                validator_set_hash: [0; 32],
                witness: vec![0, 0, 0],
            };
            let block = Arc::new(StoredBlock {
                block: row,
                transactions: Vec::new(),
            });
            Box::pin(async move { Ok(Some(block)) })
        }
        fn block_by_id(&self, _id: [u8; 32]) -> BoxFuture<'_, Read<Option<Arc<StoredBlock>>>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_request_for_one_validator_does_not_read_the_evidence_of_the_others_again() {
        let scope = SigningScope {
            chain: ChainIdentity {
                chain_id: 27_668,
                genesis_hash: [0x5c; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Chain,
        };
        let seed = MlDsaSeed::generate().expect("a seed");
        let key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let signed = |header: &BlockHeader| {
            let id = header_id(header).expect("an id");
            let witness = BlockWitness::Signature(
                sign(&key, &scope.message(SigningTag::Block, id.as_bytes())).expect("a signature"),
            );
            SignedHeader::new(header, &witness).expect("a signed header")
        };
        let rules = TxRules {
            evidence_active: true,
            ..TxRules::default()
        };
        // 24 rows against the first validator, 2 against the second; a row's height is its place.
        let accused = |index: usize| if index < 24 { [0x41; 32] } else { [0x42; 32] };
        let mut rows = Vec::new();
        for index in 0..26_usize {
            let content = u8::try_from(index * 2 + 1).expect("a byte");
            let object = Evidence::new(
                signed(&header(accused(index), content)),
                signed(&header(accused(index), content + 1)),
            )
            .expect("two headers");
            let tx = evidence_transaction(&object.encode(), &rules).expect("an evidence");
            rows.push(EvidenceRow {
                height: u32::try_from(index + 2).expect("a height"),
                id: tx.id().0,
                bytes: tx.bytes().to_vec(),
            });
        }
        let mut validators = ValidatorSet::new();
        for (name, account) in [("alphaone", [0x41; 32]), ("bravotwo", [0x42; 32])] {
            validators.put(ValidatorRecord::registered_at(
                Address::from_bytes(account),
                Name::new(name).expect("a name"),
                seed.public_key(),
                seed.public_key(),
                1,
            ));
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let chain = Counting {
            validators: Arc::new(validators),
            reads: Arc::clone(&reads),
        };
        let state = Ledger {
            rows,
            inner: EmptyState,
        };
        let config = ApiConfig::new(([127, 0, 0, 1], 0).into());
        let gateway = Gateway::new(context_over_state(
            config,
            Arc::new(chain),
            Arc::new(state),
            &enforcing(&json!({})),
        ));
        let gateway = &gateway;
        let ask_for = |name: &'static str| async move {
            let extra = json!({ "validator_identifier": { "name": name }, "limit": 1 });
            ask_with(gateway, "/finality/evidence", &extra).await
        };
        // The first request has to read every row once to learn whom it names.
        let (status, first) = ask_for("alphaone").await;
        assert_eq!(status, 200, "{first}");
        assert_eq!(first["total_count"], 24, "{first}");
        assert_eq!(first["evidence"].as_array().map(Vec::len), Some(1));
        assert!(
            reads.load(Ordering::SeqCst) >= 26,
            "{}",
            reads.load(Ordering::SeqCst)
        );
        // A request for the other validator reads its own rows, not the 24 of the first.
        reads.store(0, Ordering::SeqCst);
        let (status, second) = ask_for("bravotwo").await;
        assert_eq!(status, 200, "{second}");
        assert_eq!(second["total_count"], 2, "{second}");
        let read = reads.load(Ordering::SeqCst);
        assert!(read <= 4, "{read} block reads for 2 rows");
    }
}
