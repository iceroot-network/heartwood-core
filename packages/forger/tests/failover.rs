//! Failover across up to three relays, in list order, and the attestation routes' own selection
//! per key: a relay that goes down moves the forger to the next one, and a key that its relay
//! does not admit moves to the next relay alone.

#[path = "support/links.rs"]
mod links;

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use heartwood_forger::client::Client;
use heartwood_forger::errors::RelayError;
use heartwood_forger::options::RelayHost;
use heartwood_forger::seams::{AttestLink, Deadline, RelayLink};
use heartwood_p2p::testing::{Answer, Reply};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::internal::{
    self, AttestationRequest, CurrentRound, LastBlockData, SlotNumber,
};
use links::*;

fn answer(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
    match route {
        RouteId::GetSlotNumber => Some(internal::encode(&SlotNumber(9))),
        RouteId::GetAttestationRequest => Some(internal::encode(&AttestationRequest::Idle)),
        _ => None,
    }
}

fn deadline() -> Deadline {
    Deadline::after(Duration::from_secs(5))
}

/// Call until the answer comes from `host`: the sessions of a relay that went down close on their
/// own time, and a call in that moment fails.
async fn call_until_on(client: &Client, host: &RelayHost) {
    let start = Instant::now();
    loop {
        if client.get_slot_number(None, deadline()).await == Ok(9) && client.selected() == *host {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no answer from {host:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn the_forger_moves_down_its_list_as_its_relays_go_down() {
    let a = Relay::start(110, None, answers(answer)).await;
    let b = Relay::start(111, None, answers(answer)).await;
    let c = Relay::start(112, None, answers(answer)).await;
    let hosts = vec![a.host(), b.host(), c.host()];
    let client = Client::new(options(hosts.clone()), vec![link_key(1)]).unwrap();
    assert_eq!(
        client.select_host().await.unwrap(),
        hosts[0],
        "the first, in order"
    );
    assert_eq!(client.get_slot_number(None, deadline()).await, Ok(9));
    assert_eq!(
        (
            a.count(RouteId::GetSlotNumber),
            b.count(RouteId::GetSlotNumber)
        ),
        (1, 0)
    );
    a.stop();
    call_until_on(&client, &hosts[1]).await;
    assert!(b.count(RouteId::GetSlotNumber) >= 1);
    b.stop();
    call_until_on(&client, &hosts[2]).await;
    assert!(c.count(RouteId::GetSlotNumber) >= 1);
    c.stop();
    let start = Instant::now();
    let failure = loop {
        match client.get_slot_number(None, deadline()).await {
            Err(failure @ RelayError::HostNoResponse { .. }) => break failure,
            _ => assert!(
                start.elapsed() < Duration::from_secs(20),
                "relays are still answering"
            ),
        }
    };
    assert!(failure.to_string().contains("didn't respond"), "{failure}");
    client.dispose();
}

#[tokio::test]
async fn a_key_the_first_relay_does_not_admit_links_to_the_next_relay_alone() {
    let (key_a, key_b) = (identity(1).node_id(), identity(2).node_id());
    // The first relay admits the first key only, the second admits both.
    let a = Relay::start(113, Some(vec![key_a]), answers(answer)).await;
    let b = Relay::start(114, Some(vec![key_a, key_b]), answers(answer)).await;
    let client = Arc::new(
        Client::new(
            options(vec![a.host(), b.host()]),
            vec![link_key(1), link_key(2)],
        )
        .unwrap(),
    );
    let (first, second) = (client.key_link(0).unwrap(), client.key_link(1).unwrap());
    assert!(client.key_link(2).is_none());
    first.select().await.unwrap();
    second.select().await.unwrap();
    first.attestation_request().await.unwrap();
    second.attestation_request().await.unwrap();
    assert_eq!(
        a.count(RouteId::GetAttestationRequest),
        1,
        "the first key's poll"
    );
    assert_eq!(
        b.count(RouteId::GetAttestationRequest),
        1,
        "the second key's poll"
    );
    assert_eq!(
        a.clients(),
        vec![key_a],
        "the first relay saw only the key it admits"
    );
    client.dispose();
}

#[tokio::test]
async fn a_relay_that_links_but_fails_its_calls_is_passed_over_for_the_next_one() {
    let a = Relay::start(117, None, answers(answer)).await;
    let b = Relay::start(118, None, answers(answer)).await;
    let hosts = vec![a.host(), b.host()];
    let client = Arc::new(Client::new(options(hosts), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!(
        (
            a.count(RouteId::GetAttestationRequest),
            b.count(RouteId::GetAttestationRequest)
        ),
        (1, 0)
    );
    // The first relay keeps its session open and fails its calls: the caller says so, and the
    // next selection takes the second relay although the first is still ready.
    link.failed();
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!(
        (
            a.count(RouteId::GetAttestationRequest),
            b.count(RouteId::GetAttestationRequest)
        ),
        (1, 1)
    );
    // With the second gone, the first is used again: passed over is not struck off.
    b.stop();
    let start = Instant::now();
    while link.attestation_request().await.is_ok() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "the second relay still answers"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    link.failed();
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert_eq!(a.count(RouteId::GetAttestationRequest), 2);
    client.dispose();
}

#[tokio::test]
async fn a_forger_with_one_relay_keeps_it_after_a_failed_call() {
    let only = Relay::start(119, None, answers(answer)).await;
    let client = Arc::new(Client::new(options(vec![only.host()]), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    link.select().await.unwrap();
    link.failed();
    let started = Instant::now();
    link.select().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "passed over is not struck off"
    );
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    client.dispose();
}

#[tokio::test]
async fn a_poll_on_a_link_that_is_down_fails_and_the_next_selection_moves_on() {
    let a = Relay::start(115, None, answers(answer)).await;
    let b = Relay::start(116, None, answers(answer)).await;
    let client =
        Arc::new(Client::new(options(vec![a.host(), b.host()]), vec![link_key(1)]).unwrap());
    let link = client.key_link(0).unwrap();
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    a.stop();
    let start = Instant::now();
    while link.attestation_request().await.is_ok() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "the poll still answers"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    link.select().await.unwrap();
    assert_eq!(
        link.attestation_request().await,
        Ok(AttestationRequest::Idle)
    );
    assert!(b.count(RouteId::GetAttestationRequest) >= 1);
    client.dispose();
}

/// A relay whose link is up and whose node does not answer the round holds the slot loop's calls
/// for one deadline, and then the next call goes to the next relay that is ready.
#[tokio::test]
async fn a_relay_that_links_but_never_answers_the_round_is_passed_over_by_the_slot_loop() {
    let silent_on_round: Answer = Arc::new(|route, payload| match answer(route, payload) {
        Some(bytes) => Reply::Payload(bytes),
        None => Reply::Silence,
    });
    let mut tip = serde_json::Map::new();
    tip.insert("height".to_owned(), 1.into());
    let round = CurrentRound {
        all_validators: Vec::new(),
        can_forge: true,
        current: 1,
        current_forger: None,
        validators: Vec::new(),
        last_block: LastBlockData::new(tip).expect("a tip"),
        next_forger: None,
        reward: "0".to_owned(),
        timestamp: 8,
    };
    let serving: Answer = Arc::new(move |route, payload| match route {
        RouteId::GetCurrentRound => Reply::Payload(internal::encode(&round)),
        _ => match answer(route, payload) {
            Some(bytes) => Reply::Payload(bytes),
            None => Reply::Silence,
        },
    });
    let a = Relay::start(121, None, silent_on_round).await;
    let b = Relay::start(122, None, serving).await;
    let client =
        Arc::new(Client::new(options(vec![a.host(), b.host()]), vec![link_key(1)]).unwrap());
    let started = Instant::now();
    assert!(
        client.get_round().await.is_err(),
        "the first relay never answers"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the call is held for less than a slot of the network: {:?}",
        started.elapsed()
    );
    assert_eq!(client.get_round().await.map(|round| round.timestamp), Ok(8));
    assert_eq!(client.selected(), b.host());
    assert_eq!(
        (
            a.count(RouteId::GetCurrentRound),
            b.count(RouteId::GetCurrentRound)
        ),
        (1, 1),
        "the second call went to the second relay"
    );
    client.dispose();
}
