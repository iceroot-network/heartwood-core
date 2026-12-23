//! The forger's links over the TLS profile of wire v2, against relays on loopback: relays pinned
//! by node id (a relay whose key is not the named one gets no signature from the forger), one
//! link per consensus key, the key a relay sees on each link, the calls on the selected relay, the
//! hello of a link, and what a client refuses to be built with.
//!
//! The relays are real listeners with real handshakes (`support/links.rs`), so these tests run on
//! the real clock.

#[path = "support/links.rs"]
mod links;

use std::sync::Arc;

use heartwood_crypto::blocks::{BlockHeader, BlockId, HEADER_VERSION_1, encode_header};
use heartwood_forger::client::{Client, LinkKey};
use heartwood_forger::errors::{LinkError, RelayError};
use heartwood_forger::seams::{Deadline, RelayLink};
use heartwood_p2p::handshake::HelloRefusal;
use heartwood_p2p::testing::Reply;
use heartwood_p2p::tls::NodeId;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::{self, ListedBlock};
use heartwood_p2p_wire::codecs::peer::{StatusReply, get_status_encode_response};
use heartwood_p2p_wire::hello::{self, Hello};
use heartwood_p2p_wire::internal::finality_view::{
    self, FinalityView, FinalityViewRequest, ViewEntry,
};
use heartwood_p2p_wire::internal::{self, OwnLatest, OwnLatestRequest, SlotNumber};
use heartwood_primitives::Address;
use links::*;
use std::time::Duration;

fn slot_nine(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
    (route == RouteId::GetSlotNumber).then(|| internal::encode(&SlotNumber(9)))
}

fn key_ids(keys: &[u8]) -> Vec<NodeId> {
    keys.iter().map(|n| identity(*n).node_id()).collect()
}

#[tokio::test]
async fn a_link_presents_the_consensus_key_and_a_call_goes_to_the_relay() {
    let relay = Relay::start(100, Some(key_ids(&[1])), answers(slot_nine)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    let selected = client.select_host().await.unwrap();
    assert_eq!(selected, relay.host());
    assert_eq!(
        relay.clients(),
        key_ids(&[1]),
        "the relay saw the consensus key"
    );
    let deadline = Deadline::after(Duration::from_secs(5));
    assert_eq!(client.get_slot_number(None, deadline).await, Ok(9));
    assert_eq!(relay.count(RouteId::GetSlotNumber), 1);
    client.dispose();
}

#[tokio::test]
async fn the_latest_block_of_a_validator_is_asked_of_the_relay_by_its_account() {
    fn answers_for(route: RouteId, body: &[u8]) -> Option<Vec<u8>> {
        (route == RouteId::GetOwnLatest).then(|| {
            let request: OwnLatestRequest = internal::decode(body).expect("a request");
            internal::encode(&OwnLatest {
                validator: request.validator,
                height: 17,
            })
        })
    }
    let asked = Address::from_bytes([0x11; 32]);
    let relay = Relay::start(110, Some(key_ids(&[1])), answers(answers_for)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    assert_eq!(client.get_own_latest(&asked, deadline).await, Ok(17));
    assert_eq!(relay.count(RouteId::GetOwnLatest), 1);
    let sent: Vec<Vec<u8>> = (relay.requests().into_iter())
        .filter(|(route, _)| *route == RouteId::GetOwnLatest)
        .map(|(_, body)| body)
        .collect();
    assert_eq!(
        sent,
        [internal::encode(&OwnLatestRequest { validator: asked })]
    );
    client.dispose();
}

/// A relay that answers the finality view with the tip 40, the expected `maxHeightPrevoted` 38,
/// the finalized height 30 and, for each validator asked, the height ten times its first byte.
fn view_for_the_accounts_asked(route: RouteId, body: &[u8]) -> Option<Vec<u8>> {
    (route == RouteId::GetFinalityView).then(|| {
        let request = finality_view::decode_request(body).expect("a request");
        let own_latest = (request.validators().iter())
            .map(|validator| OwnLatest {
                validator: *validator,
                height: u32::from(validator.as_bytes()[0]) * 10,
            })
            .collect();
        let view = FinalityView::new(40, BlockId::from_bytes([9; 32]), 38, 30, own_latest);
        finality_view::encode_view(&view.expect("a view"))
    })
}

#[tokio::test]
async fn the_finality_view_is_asked_of_the_relay_for_the_validators_given() {
    let asked = vec![Address::from_bytes([3; 32]), Address::from_bytes([1; 32])];
    let relay = Relay::start(
        113,
        Some(key_ids(&[1])),
        answers(view_for_the_accounts_asked),
    )
    .await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let view = client.finality_view(&asked, deadline).await.unwrap();
    assert_eq!(
        (view.tip_height(), view.tip_id().as_bytes()),
        (40, &[9; 32])
    );
    assert_eq!(
        (view.expected_max_height_prevoted(), view.finalized_height()),
        (38, 30)
    );
    assert_eq!(view.own_latest_of(&asked[0]), Some(30));
    assert_eq!(view.own_latest_of(&asked[1]), Some(10));
    assert_eq!(relay.count(RouteId::GetFinalityView), 1);
    let sent: Vec<Vec<u8>> = (relay.requests().into_iter())
        .filter(|(route, _)| *route == RouteId::GetFinalityView)
        .map(|(_, body)| body)
        .collect();
    let request = FinalityViewRequest::new(asked.clone()).unwrap();
    assert_eq!(sent, [finality_view::encode_request(&request)]);
    // No validators: the facts of the chain alone.
    let view = client.finality_view(&[], deadline).await.unwrap();
    assert!(view.own_latest().is_empty());
    client.dispose();
}

#[tokio::test]
async fn a_view_that_does_not_answer_the_validators_asked_is_not_taken() {
    fn other_validators(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
        (route == RouteId::GetFinalityView).then(|| {
            let other = OwnLatest {
                validator: Address::from_bytes([0x22; 32]),
                height: 17,
            };
            let view = FinalityView::new(40, BlockId::from_bytes([9; 32]), 38, 30, vec![other]);
            finality_view::encode_view(&view.expect("a view"))
        })
    }
    let relay = Relay::start(114, Some(key_ids(&[1])), answers(other_validators)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let asked = [Address::from_bytes([0x11; 32])];
    let failure = client.finality_view(&asked, deadline).await.unwrap_err();
    assert!(
        failure.to_string().contains("not for the validators asked"),
        "{failure}"
    );
    // A view of fewer entries than the request named is not taken either: the relay answers one
    // entry for a request of two.
    let longer = [
        Address::from_bytes([0x22; 32]),
        Address::from_bytes([0x33; 32]),
    ];
    let failure = client.finality_view(&longer, deadline).await.unwrap_err();
    assert!(
        failure.to_string().contains("not for the validators asked"),
        "{failure}"
    );
    client.dispose();
}

#[tokio::test]
async fn a_view_longer_than_the_validators_asked_allow_is_not_taken() {
    // A well-formed view of every seat, to a request that names one validator: it is above the
    // reply bound of one entry.
    fn every_seat(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
        (route == RouteId::GetFinalityView).then(|| {
            let seats = (1..=53u8).map(|byte| OwnLatest {
                validator: Address::from_bytes([byte; 32]),
                height: u32::MAX,
            });
            let view = FinalityView::new(
                u32::MAX,
                BlockId::from_bytes([9; 32]),
                38,
                30,
                seats.collect(),
            );
            finality_view::encode_view(&view.expect("a view"))
        })
    }
    let relay = Relay::start(117, Some(key_ids(&[1])), answers(every_seat)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let one = [Address::from_bytes([1; 32])];
    assert!(client.finality_view(&one, deadline).await.is_err());
    client.dispose();
}

#[tokio::test]
async fn a_view_just_above_the_bound_of_the_validators_asked_is_refused_for_its_length() {
    // A well-formed view of three entries with one-digit heights and withheld rounds, to a
    // request that names two validators: its text is above the reply bound of two entries (which
    // counts ten digits for each number) by less than the room that the frame adds, so the check
    // of the text against the bound is the one that refuses it. (A third entry with ten digits
    // would be cut by the session first.)
    fn three_for_two(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
        (route == RouteId::GetFinalityView).then(|| {
            let seats = (1..=3u8).map(|byte| ViewEntry {
                validator: Address::from_bytes([byte; 32]),
                height: 1,
                withheld_until_round: 1,
            });
            let id = BlockId::from_bytes([9; 32]);
            let view = FinalityView::with_entries(1, id, 1, 1, 1, seats.collect());
            finality_view::encode_view(&view.expect("a view"))
        })
    }
    let limit = finality_view::finality_view_reply_limit(2);
    let text = three_for_two(RouteId::GetFinalityView, &[]).unwrap();
    assert!(text.len() > limit, "{} is not above {limit}", text.len());
    let relay = Relay::start(119, Some(key_ids(&[1])), answers(three_for_two)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let two = [Address::from_bytes([1; 32]), Address::from_bytes([2; 32])];
    let failure = client.finality_view(&two, deadline).await.unwrap_err();
    assert!(
        failure
            .to_string()
            .contains("longer than the validators asked allow"),
        "{failure}"
    );
    client.dispose();
}

#[tokio::test]
async fn a_view_of_exactly_the_bound_of_the_validators_asked_is_taken() {
    // The longest text for one validator: three heights, the set sequence, and the entry's
    // height and withheld round of ten digits each.
    fn longest_for_one(route: RouteId, body: &[u8]) -> Option<Vec<u8>> {
        (route == RouteId::GetFinalityView).then(|| {
            let request = finality_view::decode_request(body).expect("a request");
            let validator = request.validators()[0];
            let entry = ViewEntry {
                validator,
                height: u32::MAX,
                withheld_until_round: u32::MAX,
            };
            let view = FinalityView::with_entries(
                u32::MAX,
                BlockId::from_bytes([9; 32]),
                u32::MAX,
                u32::MAX,
                u32::MAX,
                vec![entry],
            );
            finality_view::encode_view(&view.expect("a view"))
        })
    }
    let relay = Relay::start(118, Some(key_ids(&[1])), answers(longest_for_one)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let one = [Address::from_bytes([1; 32])];
    let view = client.finality_view(&one, deadline).await.unwrap();
    assert_eq!(view.own_latest_of(&one[0]), Some(u32::MAX));
    assert_eq!(view.withheld_until_round_of(&one[0]), Some(u32::MAX));
    assert_eq!(view.set_sequence(), u32::MAX);
    assert_eq!(
        finality_view::encode_view(&view).len(),
        finality_view::finality_view_reply_limit(1)
    );
    client.dispose();
}

#[tokio::test]
async fn more_validators_than_seats_are_not_asked_and_a_validator_twice_is_not_asked() {
    let relay = Relay::start(
        115,
        Some(key_ids(&[1])),
        answers(view_for_the_accounts_asked),
    )
    .await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let many: Vec<Address> = (1..=54u8)
        .map(|byte| Address::from_bytes([byte; 32]))
        .collect();
    assert!(client.finality_view(&many, deadline).await.is_err());
    let twice = [Address::from_bytes([1; 32]), Address::from_bytes([1; 32])];
    assert!(client.finality_view(&twice, deadline).await.is_err());
    assert_eq!(relay.count(RouteId::GetFinalityView), 0, "nothing was sent");
    client.dispose();
}

#[tokio::test]
async fn a_relay_that_does_not_serve_the_finality_view_gives_an_error_and_no_view() {
    let relay = Relay::start(116, Some(key_ids(&[1])), answers(slot_nine)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    assert!(client.finality_view(&[], deadline).await.is_err());
    client.dispose();
}

#[tokio::test]
async fn a_block_of_the_relays_chain_is_asked_by_its_height_and_the_first_genesis_height_has_none()
{
    fn answers_for(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
        (route == RouteId::GetBlocks).then(|| {
            blocks::get_blocks_encode_response(&[ListedBlock {
                block: vec![7, 8, 9],
            }])
        })
    }
    let relay = Relay::start(112, Some(key_ids(&[1])), answers(answers_for)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    assert_eq!(client.get_block(5, deadline).await, Ok(Some(vec![7, 8, 9])));
    let sent: Vec<Vec<u8>> = (relay.requests().into_iter())
        .filter(|(route, _)| *route == RouteId::GetBlocks)
        .map(|(_, body)| body)
        .collect();
    assert_eq!(sent.len(), 1);
    let asked = blocks::get_blocks_decode_request(&sent[0]).expect("a request");
    assert_eq!(
        (asked.last_block_height, asked.block_limit, asked.serialised),
        (Some(4), Some(1), Some(true))
    );
    // Height 1 is the genesis block, which no relay sends: nothing is asked.
    assert_eq!(client.get_block(1, deadline).await, Ok(None));
    assert_eq!(relay.count(RouteId::GetBlocks), 1);
    client.dispose();
}

#[tokio::test]
async fn an_answer_for_another_validator_is_not_taken() {
    fn answers_for(route: RouteId, _: &[u8]) -> Option<Vec<u8>> {
        (route == RouteId::GetOwnLatest).then(|| {
            internal::encode(&OwnLatest {
                validator: Address::from_bytes([0x22; 32]),
                height: 17,
            })
        })
    }
    let relay = Relay::start(111, Some(key_ids(&[1])), answers(answers_for)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let asked = Address::from_bytes([0x11; 32]);
    let failure = client.get_own_latest(&asked, deadline).await.unwrap_err();
    assert!(
        failure.to_string().contains("another validator"),
        "{failure}"
    );
    client.dispose();
}

#[tokio::test]
async fn a_relay_that_does_not_serve_the_latest_block_route_gives_an_error_and_no_height() {
    // A stock relay that answers other routes and has none for `getOwnLatest`: the call is an
    // error, not a height (a forger then signs nothing in that attempt). The relay ends the
    // link after the refusal, so an older relay costs a new link at every attempt.
    let relay = Relay::start(121, Some(key_ids(&[1])), answers(slot_nine)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    let deadline = Deadline::after(Duration::from_secs(5));
    let asked = Address::from_bytes([0x11; 32]);
    assert!(client.get_own_latest(&asked, deadline).await.is_err());
    client.dispose();
}

#[tokio::test]
async fn one_link_per_consensus_key_to_each_relay() {
    let relay = Relay::start(101, Some(key_ids(&[1, 2, 3])), answers(slot_nine)).await;
    let keys = vec![link_key(1), link_key(2), link_key(3)];
    let client = Client::new(options(vec![relay.host()]), keys).unwrap();
    client.select_host().await.unwrap();
    until("three links", || relay.clients().len() == 3).await;
    let mut seen = relay.clients();
    seen.sort();
    let mut want = key_ids(&[1, 2, 3]);
    want.sort();
    assert_eq!(seen, want, "each key linked once");
    // A later selection finds the links ready and opens no other.
    client.select_host().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(relay.clients().len(), 3);
    client.dispose();
}

#[tokio::test]
async fn a_link_replaced_after_a_slow_open_leaves_one_live_session_for_its_key() {
    // The relay completes the handshake and holds the WebSocket open past the forger's limit
    // (5 s): the link is replaced, and the first must not stay alive beside the second.
    let relay = Relay::start_stalled(109, Some(key_ids(&[1])), answers(slot_nine)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    let start = tokio::time::Instant::now();
    while relay.clients().len() < 2 {
        assert!(start.elapsed() < Duration::from_secs(30), "no second link");
        let _ = client.select_host().await;
    }
    assert!(relay.live() <= 1, "two live links for one key");
    relay.release();
    assert_eq!(client.select_host().await.unwrap(), relay.host());
    until("one live link", || relay.live() == 1).await;
    client.dispose();
}

#[tokio::test]
async fn a_relay_that_does_not_admit_a_key_gets_no_link_for_it() {
    let relay = Relay::start(102, Some(key_ids(&[1])), answers(slot_nine)).await;
    let keys = vec![link_key(1), link_key(2)];
    let client = Client::new(options(vec![relay.host()]), keys).unwrap();
    client.select_host().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(relay.clients(), key_ids(&[1]));
    client.dispose();
}

#[tokio::test]
async fn a_relay_that_states_another_chain_gets_no_link() {
    // The relay is the named one and admits the key; its hello is that of another chain, so the
    // forger refuses the link once the relay has answered.
    let relay = Relay::start_of_chain(107, None, answers(slot_nine), 1).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    let failure = client.select_host().await.unwrap_err();
    assert!(
        matches!(failure, RelayError::HostNoResponse { .. }),
        "{failure:?}"
    );
    assert_eq!(
        relay.count(RouteId::GetSlotNumber),
        0,
        "no call reached the relay"
    );
    client.dispose();
}

#[tokio::test]
async fn a_relay_whose_hello_is_unanswered_is_not_selected_until_it_is() {
    // The relay's link is open, its hello held back by the test: no timing decides the outcome.
    let relay = Relay::start_held(108, None, answers(slot_nine)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    let failure = client.select_host().await.unwrap_err();
    assert!(
        matches!(failure, RelayError::HostNoResponse { .. }),
        "a relay that has not answered the hello was selected: {failure:?}"
    );
    relay.release();
    assert_eq!(client.select_host().await.unwrap(), relay.host());
    client.dispose();
}

#[tokio::test]
async fn a_call_without_a_key_goes_on_an_accepted_link_and_not_on_one_whose_hello_is_unanswered() {
    // One relay, two keys: the hellos of one key's links are held back by the test, the other
    // key's are answered. The relay is chosen on the accepted link, and a call that names no key
    // must go out on it too, whichever key comes first.
    for (seed, held) in [(110, 1), (111, 2)] {
        let relay = Relay::start_held_for(seed, answers(slot_nine), key_ids(&[held])).await;
        let keys = vec![link_key(1), link_key(2)];
        let client = Client::new(options(vec![relay.host()]), keys).unwrap();
        assert_eq!(client.select_host().await.unwrap(), relay.host());
        until("both links", || relay.clients().len() == 2).await;
        // Both WebSockets open: the held link's session is ready but its hello is unjudged.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let deadline = Deadline::after(Duration::from_secs(5));
        assert_eq!(
            client.get_slot_number(None, deadline).await,
            Ok(9),
            "key {held}'s hello held"
        );
        assert!(relay.held_requests().is_empty(), "key {held}'s hello held");
        assert_eq!(relay.count(RouteId::GetSlotNumber), 1);
        client.dispose();
    }
}

/// The relay's status at a tip of height 5, and slot 9.
fn status_and_slot(route: RouteId, payload: &[u8]) -> Option<Vec<u8>> {
    let header = BlockHeader {
        version: HEADER_VERSION_1,
        timestamp: 40,
        height: 5,
        previous_block: [1; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 0,
        payload_length: 0,
        payload_root: [0; 32],
        witness_root: [0; 32],
        economics_hash: [0; 32],
        producer: [2; 32],
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    };
    (route == RouteId::GetStatus)
        .then(|| {
            get_status_encode_response(&StatusReply {
                header: encode_header(&header).expect("a header"),
                attestations: Vec::new(),
            })
        })
        .or_else(|| slot_nine(route, payload))
}

#[tokio::test]
async fn a_call_without_a_key_goes_on_a_link_that_answered_and_not_on_one_the_relay_refuses() {
    // One relay, two keys: the relay accepts the hellos of both, but refuses every request on the
    // links of one key (403), as a relay that does not serve that validator. A call that names no
    // key must go out on the link that answered, whichever key comes first.
    for (seed, refused) in [(112, 1), (113, 2)] {
        let relay =
            Relay::start_refusing_for(seed, answers(status_and_slot), key_ids(&[refused])).await;
        let keys = vec![link_key(1), link_key(2)];
        let client = Client::new(options(vec![relay.host()]), keys).unwrap();
        assert_eq!(client.select_host().await.unwrap(), relay.host());
        let served = || relay.count(RouteId::GetStatus) - refused_count(&relay, RouteId::GetStatus);
        until("the served link's status", || served() >= 1).await;
        until("the refused link's status", || {
            refused_count(&relay, RouteId::GetStatus) >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        for _ in 0..5 {
            let deadline = Deadline::after(Duration::from_secs(5));
            assert_eq!(
                client.get_slot_number(None, deadline).await,
                Ok(9),
                "key {refused} refused"
            );
        }
        assert_eq!(refused_count(&relay, RouteId::GetSlotNumber), 0);
        client.dispose();
    }
}

fn refused_count(relay: &Relay, route: RouteId) -> usize {
    (relay.held_requests().iter())
        .filter(|(r, _)| *r == route)
        .count()
}

#[tokio::test]
async fn a_relay_whose_key_is_not_the_named_one_gets_no_signature_from_any_key() {
    // A valid relay key, but not the one the forger was told to expect.
    let relay = Relay::start(103, None, answers(slot_nine)).await;
    let named = identity(200).node_id();
    let keys = vec![link_key(1), link_key(2)];
    let signers: Vec<_> = keys.iter().map(|key| key.identity.clone()).collect();
    let client = Client::new(options(vec![relay.host_pinned_to(named)]), keys).unwrap();
    let failure = client.select_host().await.unwrap_err();
    assert!(
        matches!(failure, RelayError::HostNoResponse { .. }),
        "{failure:?}"
    );
    assert!(relay.clients().is_empty(), "no handshake completed");
    for signer in signers {
        assert_eq!(
            signer.signatures_made(),
            0,
            "the forger signed for a relay it did not name"
        );
    }
    client.dispose();
}

#[tokio::test]
async fn a_relay_that_says_nothing_is_passed_over_and_gets_no_signature() {
    let (silent_at, held) = silent().await;
    let relay = Relay::start(104, None, answers(slot_nine)).await;
    let mut silent_host = relay.host();
    silent_host.port = silent_at.port();
    silent_host.node_id = identity(190).node_id();
    let keys = vec![link_key(1)];
    let signer = keys[0].identity.clone();
    let client = Client::new(options(vec![silent_host, relay.host()]), keys).unwrap();
    let selected = client.select_host().await.unwrap();
    assert_eq!(
        selected,
        relay.host(),
        "the second relay, the first being silent"
    );
    assert_eq!(
        signer.signatures_made(),
        u64::try_from(relay.clients().len()).unwrap(),
        "one signature per completed link, none for the silent relay"
    );
    held.abort();
    client.dispose();
}

#[tokio::test]
async fn the_hello_of_a_link_is_the_specifications_forger_hello_for_its_key() {
    ready();
    let spec = include_str!("../../../docs/spec/wire.md");
    let block = spec
        .split("```example hello\n")
        .nth(1)
        .unwrap()
        .split("\n```")
        .next()
        .unwrap();
    let line = block
        .lines()
        .find_map(|l| l.strip_prefix("hello_forger_hex = "))
        .unwrap();
    let mut example = heartwood_primitives::hex::decode(line).unwrap();
    let mut facts = FACTS;
    facts.chain.genesis_hash = example[9..41].try_into().unwrap();
    facts.next = Some((1_000, 2));
    let key = LinkKey {
        validator: heartwood_primitives::Address::from_bytes([0x61; 32]),
        ..link_key(7)
    };
    let id = key.identity.node_id();
    // The example's node id is the specification's key alice, whose secret nobody holds: the
    // forger's own is spliced in at its offset.
    example[49..81].copy_from_slice(&id.0);
    let mut options = options(vec![
        Relay::start(105, None, answers(slot_nine)).await.host(),
    ]);
    options.facts = facts;
    let client = Client::new(options, vec![key]).unwrap();
    assert_eq!(client.hello(0).unwrap(), example);
    let read: Hello = hello::decode(&client.hello(0).unwrap()).unwrap();
    assert_eq!((read.p2p_port, read.api_port, read.indexer_port), (0, 0, 0));
    assert_eq!(read.validator, Some([0x61; 32]));
    assert_eq!(read.node_id, id.0);
    assert_eq!(client.hello(1), Err(LinkError::Hello), "no such key");
}

#[tokio::test]
async fn a_client_is_not_built_without_keys_or_with_a_key_twice_or_with_the_wrong_relay_count() {
    ready();
    let relay = Relay::start(106, None, answers(slot_nine)).await;
    let one = || options(vec![relay.host()]);
    assert_eq!(Client::new(one(), vec![]).err(), Some(LinkError::NoKeys));
    let twice = vec![link_key(1), link_key(2), link_key(1)];
    assert_eq!(
        Client::new(one(), twice).err(),
        Some(LinkError::RepeatedKey { index: 2 })
    );
    assert_eq!(
        Client::new(options(vec![]), vec![link_key(1)]).err(),
        Some(LinkError::Relays { count: 0 })
    );
    let four: Vec<_> = (0..4u8)
        .map(|n| {
            let mut host = relay.host();
            host.port = host.port.saturating_add(u16::from(n));
            host.node_id = identity(210 + n).node_id();
            host
        })
        .collect();
    assert_eq!(
        Client::new(options(four), vec![link_key(1)]).err(),
        Some(LinkError::Relays { count: 4 })
    );
    let mut long = one();
    long.version = "x".repeat(33);
    assert_eq!(
        Client::new(long, vec![link_key(1)]).err(),
        Some(LinkError::Hello)
    );
    assert!(Client::new(one(), vec![link_key(1)]).is_ok());
    let _ = Arc::new(0);
}

#[tokio::test]
async fn a_relay_that_refuses_the_round_for_the_version_is_read_as_that_refusal() {
    // The refusal a relay of the finality release answers to a forger of another protocol version
    // at the next block: a graceful error that names the wire's code and keeps the link.
    let refusing: heartwood_p2p::testing::Answer = Arc::new(|route, _| {
        match route {
        RouteId::GetCurrentRound => Reply::Error {
            status: 499,
            payload: br#"{"error":"Unknown","message":"incompatible_protocol: the forger's protocol version at the next block is not this relay's; restart the forger on the relay's release"}"#.to_vec(),
        },
        _ => Reply::Silence,
    }
    });
    let relay = Relay::start(107, None, refusing).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    let refused = client.get_round().await.expect_err("the round is refused");
    assert!(refused.is_version_refusal(), "{refused}");
    // The link stays: another route is still asked on it.
    let deadline = Deadline::after(Duration::from_secs(5));
    assert!(client.get_slot_number(None, deadline).await.is_err());
    assert_eq!(relay.count(RouteId::GetSlotNumber), 1);
    // Another failure of the round is not that refusal.
    let other = RelayError::host_no_response(&[relay.host()]);
    assert!(!other.is_version_refusal());
    client.dispose();
}

#[tokio::test]
async fn a_forger_that_links_again_ends_its_links_and_makes_new_ones() {
    let relay = Relay::start(108, Some(key_ids(&[1])), answers(slot_nine)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    client.select_host().await.unwrap();
    assert_eq!(relay.clients().len(), 1);
    // The relay answers no status here, so the facts stay those of the first hello; the links are
    // ended all the same, and the next selection makes a new one.
    assert!(
        !client.relink().await,
        "no status was answered, so no tip was learned"
    );
    client.select_host().await.unwrap();
    until("the new link", || relay.clients().len() == 2).await;
    let deadline = Deadline::after(Duration::from_secs(5));
    assert_eq!(client.get_slot_number(None, deadline).await, Ok(9));
    client.dispose();
}

/// The lines this thread logs while the guard is held.
#[derive(Clone, Default)]
struct Written(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Written {
    type Writer = Written;

    fn make_writer(&'a self) -> Written {
        self.clone()
    }
}

/// A second subscriber, which wants no event, kept for the rest of the process.
///
/// `tracing` caches, once for all threads, whether any subscriber wants a call site's events.
/// While exactly one subscriber exists it asks only the subscriber of the thread that reaches the
/// call site first, and when that is another test's thread, which has none, the call site is
/// cached as wanted by no one: the test that captures lines then never sees its line, on some runs
/// with several tests at once. With a second subscriber alive `tracing` asks every
/// subscriber of the process, whichever thread gets there first. This one wants nothing, so no
/// other test's thread logs anything.
fn other_subscriber() -> &'static tracing::Dispatch {
    static OTHER: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    OTHER.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()))
}

#[tokio::test]
async fn a_relay_that_refuses_the_hello_of_a_key_is_named_with_its_code_once() {
    let written = Written::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(written.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _other = other_subscriber();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let relay = Relay::start_refusing_hello(114, HelloRefusal::ValidatorKey).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1)]).unwrap();
    // Ten sweeps make the link again and again; every hello is refused.
    assert!(client.select_host().await.is_err());
    assert!(relay.clients().len() >= 2, "{}", relay.clients().len());
    let text = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
    let named: Vec<&str> = (text.lines())
        .filter(|line| line.contains("validator_key_mismatch"))
        .collect();
    assert_eq!(named.len(), 1, "one line for the key and the relay: {text}");
    let host = relay.host();
    let validator = Address::from_bytes([1; 32]).to_text(FACTS.chain.hrp);
    assert!(
        named[0].contains(&format!("{}:{}", host.address, host.port)),
        "{text}"
    );
    assert!(named[0].contains(&validator), "{text}");
    assert!(named[0].contains("WARN"), "{text}");
    client.dispose();
}

#[tokio::test]
async fn a_forger_names_the_relay_each_of_its_links_reaches() {
    let written = Written::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(written.clone())
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .finish();
    let _other = other_subscriber();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let relay = Relay::start(111, Some(key_ids(&[1, 2])), answers(slot_nine)).await;
    let client = Client::new(options(vec![relay.host()]), vec![link_key(1), link_key(2)]).unwrap();
    client.select_host().await.unwrap();
    let host = relay.host();
    let named = format!(
        "The forger is linked to the relay at {}:{}",
        host.address, host.port
    );
    let read = || String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
    let counted = |text: &str| text.lines().filter(|line| line.contains(&named)).count();
    // Each link's line comes when its hello is answered, a moment after the relay saw the key.
    for _ in 0..100 {
        if counted(&read()) == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let text = read();
    assert_eq!(
        counted(&text),
        2,
        "one line for each link of the two keys: {text}"
    );
    client.dispose();
}
