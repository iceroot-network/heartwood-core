//! The ban hammer's rules with a paused clock: one session per node id, each ban reason, the
//! socket-close bans from 60 s after the first sync, the lifting of a ban after `banSeconds`, and
//! the exemption of the forger's addresses; then the same rules through the server.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::scoring::{Offence, Sanction, ScoreRules, Scoring, Source};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::ban_hammer::{BanHammer, SWEEP_AT, SYNC_GRACE_MS, format_seconds};
use heartwood_p2p::server::controllers::VALIDATION_FAILED;
use heartwood_p2p::server::seams::{ServerRefusal, SessionId};
use heartwood_p2p::server::session::SessionEnd;
use heartwood_p2p::testing::server::StubAnswer;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::nes::Message;
use server_support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::sleep;

const SYNCED: i64 = START_MS - SYNC_GRACE_MS;

fn node(n: u8) -> [u8; 32] {
    [n; 32]
}

fn terminated(reason: &str) -> SessionEnd {
    SessionEnd::Terminated {
        reason: reason.to_owned(),
    }
}

#[test]
fn a_new_socket_evicts_nothing_and_a_proved_node_id_has_one_session() {
    let bans = BanHammer::new(10, vec![FORGER]);
    // A session that has proved an id and not finished its handshake holds nothing and replaces
    // no one; sockets are named by no address.
    for (n, ip, id) in [(1, 2, 7), (2, 2, 8), (3, 3, 7), (4, 4, 9)] {
        bans.opened(peer(ip), SessionId(n));
        bans.identified(SessionId(n), node(id));
    }
    bans.opened(peer(5), SessionId(5));
    assert_eq!(bans.node_of(SessionId(5)), None);
    assert_eq!(bans.took_over(SessionId(5)), None, "no id, no holding");
    assert_eq!(bans.took_over(SessionId(1)), None);
    assert_eq!(bans.took_over(SessionId(2)), None);
    assert!(!bans.replaced(SessionId(1)));
    // A newer session of the id that finishes its handshake replaces the older, whatever its
    // address.
    assert_eq!(bans.took_over(SessionId(3)), Some(SessionId(1)));
    assert!(bans.replaced(SessionId(1)) && !bans.replaced(SessionId(3)));
    // Taking over again replaces no one, and another id's holder is not touched.
    assert_eq!(bans.took_over(SessionId(3)), None);
    assert_eq!(bans.took_over(SessionId(4)), None);
    // The replaced session's close bans nobody, even where a close bans: a socket that made no
    // request after the sync.
    bans.closed(
        peer(2),
        SessionId(1),
        &SessionEnd::Closed,
        START_MS,
        Some(SYNCED),
    );
    assert!(!bans.is_banned(peer(2), START_MS) && !bans.node_banned(node(7), START_MS));
    // A holder that closed holds nothing: the next session of its id replaces no one.
    bans.closed(peer(3), SessionId(3), &SessionEnd::Closed, START_MS, None);
    bans.opened(peer(6), SessionId(6));
    bans.identified(SessionId(6), node(7));
    assert_eq!(bans.took_over(SessionId(6)), None);
    // A replaced session that closes later does not unseat its successor.
    bans.opened(peer(7), SessionId(7));
    bans.identified(SessionId(7), node(7));
    assert_eq!(bans.took_over(SessionId(7)), Some(SessionId(6)));
    bans.closed(peer(6), SessionId(6), &SessionEnd::Closed, START_MS, None);
    assert!(!bans.replaced(SessionId(7)));
    assert_eq!(bans.node_of(SessionId(7)), Some(node(7)));
}

#[test]
fn a_refusal_given_after_the_socket_closed_leaves_no_entry_behind() {
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.opened(peer(2), SessionId(1));
    bans.closed(peer(2), SessionId(1), &SessionEnd::Closed, START_MS, None);
    // AwaitBlock runs on after a close: the refusal that ends it comes when the id is gone.
    bans.refused(SessionId(1));
    assert_eq!(bans.refused_len(), 0);
    // An open session's refusal is listed until its close.
    bans.opened(peer(2), SessionId(2));
    bans.refused(SessionId(2));
    assert_eq!(bans.refused_len(), 1);
    bans.closed(peer(2), SessionId(2), &SessionEnd::Closed, START_MS, None);
    assert_eq!(bans.refused_len(), 0);
}

#[test]
fn a_ban_lasts_its_seconds_and_keeps_its_first_reason() {
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.ban(peer(2), "Rate limit exceeded", START_MS);
    assert!(bans.is_banned(peer(2), START_MS + 9_999));
    // A renewal restarts the time and keeps the first reason.
    bans.ban(peer(2), "Validation failed", START_MS + 5_000);
    assert!(bans.is_banned(peer(2), START_MS + 14_999));
    assert_eq!(bans.reason(peer(2)).as_deref(), Some("Rate limit exceeded"));
    // The ban is lifted at the next connection after its time.
    assert!(!bans.is_banned(peer(2), START_MS + 15_000));
    assert_eq!(bans.reason(peer(2)), None);
    assert!(!bans.is_banned(peer(3), START_MS));
}

#[test]
fn a_long_ban_list_drops_its_expired_bans() {
    use std::net::{IpAddr, Ipv6Addr};
    let bans = BanHammer::new(10, vec![FORGER]);
    // One address in each /64: a ban of an IPv6 address bans its /64 too.
    let address = |n: u32| {
        IpAddr::V6(Ipv6Addr::from(
            (0x2001_0db8_u128 << 96) | (u128::from(n) << 64),
        ))
    };
    let listed = u32::try_from(SWEEP_AT).unwrap();
    for n in 0..listed {
        bans.ban(address(n), "Not a websocket connection", START_MS);
    }
    // Up to the threshold, an expired ban stays until its address connects again, as in the
    // reference; a ban that takes the list past it drops every expired one.
    bans.ban(peer(2), "Validation failed", START_MS + 10_000);
    // The /64s of the addresses are listed beside them and are swept by the next ban of a /64.
    bans.ban(address(listed), "Validation failed", START_MS + 10_000);
    assert_eq!(bans.reason(address(0)), None);
    assert_eq!(bans.reason(address(listed - 1)), None);
    assert_eq!(bans.reason(peer(2)).as_deref(), Some("Validation failed"));
    // A ban still running is kept.
    bans.ban(peer(3), "Validation failed", START_MS + 10_000);
    for n in 0..listed {
        bans.ban(address(n), "Not a websocket connection", START_MS + 15_000);
    }
    bans.ban(peer(4), "Validation failed", START_MS + 20_000);
    assert!(bans.is_banned(peer(3), START_MS + 19_999));
    assert!(bans.reason(address(7)).is_some());
}

#[test]
fn the_forger_and_a_ban_time_of_0_ban_nobody() {
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.ban(FORGER, "Rate limit exceeded", START_MS);
    let end = terminated("Malicious ping frame received");
    bans.opened(FORGER, SessionId(1));
    bans.closed(FORGER, SessionId(1), &end, START_MS, Some(SYNCED));
    assert!(!bans.is_banned(FORGER, START_MS));
    let off = BanHammer::new(0, Vec::new());
    off.ban(peer(2), "Rate limit exceeded", START_MS);
    off.opened(peer(2), SessionId(1));
    off.closed(peer(2), SessionId(1), &end, START_MS, Some(SYNCED));
    assert!(!off.is_banned(peer(2), START_MS));
}

#[test]
fn a_socket_closes_into_a_ban_by_its_reason_or_after_the_sync_by_what_it_did() {
    let close = |end: &SessionEnd, established: bool, synced: Option<i64>| {
        let bans = BanHammer::new(10, vec![FORGER]);
        bans.opened(peer(2), SessionId(1));
        if established {
            bans.established(peer(2), SessionId(1));
        }
        bans.closed(peer(2), SessionId(1), end, START_MS, synced);
        bans.reason(peer(2))
    };
    let reason = terminated("Invalid payload received");
    for synced in [None, Some(START_MS), Some(SYNCED)] {
        let ban = close(&reason, true, synced);
        assert_eq!(ban.as_deref(), Some("Invalid payload received"));
    }
    let (closed, handshake) = (SessionEnd::Closed, SessionEnd::Handshake);
    // Until 60 s after the first sync, a close alone bans nobody.
    for synced in [None, Some(SYNCED + 1)] {
        assert_eq!(close(&closed, false, synced), None);
        assert_eq!(close(&handshake, false, synced), None);
    }
    let ban = close(&closed, false, Some(SYNCED));
    assert_eq!(ban.as_deref(), Some("Did not make an endpoint request"));
    assert_eq!(close(&closed, true, Some(SYNCED)), None);
    let ban = close(&handshake, false, Some(SYNCED));
    assert_eq!(
        ban.as_deref(),
        Some("Failed to complete websocket handshake")
    );
    // An address already banned keeps its ban and its reason.
    let bans = BanHammer::new(10, vec![FORGER]);
    bans.ban(peer(2), "Rate limit exceeded", START_MS);
    bans.opened(peer(2), SessionId(1));
    bans.closed(peer(2), SessionId(1), &reason, START_MS + 3_000, None);
    assert!(!bans.is_banned(peer(2), START_MS + 10_000));
}

#[test]
fn ban_times_read_as_the_reference_writes_them() {
    let cases = [
        (1, "1 second"),
        (10, "10 seconds"),
        (60, "1 minute"),
        (61, "1 minute and 1 second"),
        (3_600, "1 hour"),
        (3_662, "1 hour, 1 minute and 2 seconds"),
        (86_400, "1 day"),
        (90_061, "1 day, 1 hour, 1 minute and 1 second"),
        (172_800, "2 days"),
    ];
    for (seconds, text) in cases {
        assert_eq!(format_seconds(seconds), text);
    }
}

/// One refusal below 499 from `ip`: a stranger asking an internal route, which ends its socket.
async fn refused_once(bench: &Bench, ip: std::net::IpAddr) {
    let mut raw = bench.raw(ip).await.expect("the address is not banned");
    raw.hello().await;
    raw.request(2, RouteId::GetSlotNumber, b"{}".to_vec()).await;
    assert_eq!(raw.next().await, Sent::Ended);
    sleep(Duration::from_millis(1)).await;
}

#[tokio::test(start_paused = true)]
async fn refusals_below_499_add_up_to_a_ban_until_its_time_passes() {
    let bench = Bench::new().await;
    // Each refusal ends the socket and scores 25: three keep the address's place, the fourth bans.
    for _ in 0..3 {
        refused_once(&bench, peer(2)).await;
        assert_eq!(bench.server.ban_reason(peer(2)), None);
    }
    refused_once(&bench, peer(2)).await;
    let reason = bench.server.ban_reason(peer(2));
    assert_eq!(reason.as_deref(), Some("IP unauthorised on internal route"));
    assert!(
        bench.raw(peer(2)).await.is_none(),
        "a banned address's connection is dropped"
    );
    bench.fakes.clock.advance(10_000);
    assert!(bench.raw(peer(2)).await.is_some());
    assert_eq!(bench.server.ban_reason(peer(2)), None);
}

#[tokio::test(start_paused = true)]
async fn a_step_of_the_wall_clock_neither_ends_a_ban_early_nor_makes_it_last() {
    for step in [3_600_000, -3_600_000] {
        let bench = Bench::new().await;
        for _ in 0..4 {
            refused_once(&bench, peer(2)).await;
        }
        bench.fakes.clock.step(step);
        assert!(bench.raw(peer(2)).await.is_none(), "{step}: banned");
        bench.fakes.clock.advance(9_999);
        assert!(bench.raw(peer(2)).await.is_none(), "{step}: banned");
        bench.fakes.clock.advance(1);
        assert!(
            bench.raw(peer(2)).await.is_some(),
            "{step}: the ban is over"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn refusals_that_are_spread_over_time_decay_and_ban_nobody() {
    let bench = Bench::new().await;
    // 25 points a refusal and 20 a minute of decay: one refusal every two minutes never adds up.
    for _ in 0..8 {
        refused_once(&bench, peer(2)).await;
        bench.fakes.clock.advance(120_000);
    }
    assert_eq!(bench.server.ban_reason(peer(2)), None);
}

#[tokio::test(start_paused = true)]
async fn without_enforcement_a_refusal_bans_at_once_as_the_reference_does_and_is_scored() {
    let rules = ScoreRules {
        enforce: false,
        ..ScoreRules::default()
    };
    let scoring = Arc::new(Scoring::new(rules));
    let bench = Bench::scored(options(), Arc::clone(&scoring)).await;
    refused_once(&bench, peer(2)).await;
    assert_eq!(
        bench.server.ban_reason(peer(2)).as_deref(),
        Some("IP unauthorised on internal route")
    );
    assert_eq!(scoring.score(peer(2), START_MS), 25);
}

#[tokio::test(start_paused = true)]
async fn a_request_over_the_rate_limit_scores_ten_and_ten_of_them_ban() {
    let scoring = Arc::new(Scoring::default());
    let bench = Bench::scored(options(), Arc::clone(&scoring)).await;
    // getPeers is limited to two a second: the third request of a socket in a second is a 429,
    // which ends the socket and scores 10 against the address.
    for round in 1..=10_u32 {
        let mut raw = bench
            .raw(peer(2))
            .await
            .expect("the address is not banned yet");
        raw.hello().await;
        for id in 2..5 {
            raw.request(id, RouteId::GetPeers, status_request(VERSION))
                .await;
        }
        while raw.next().await != Sent::Ended {}
        sleep(Duration::from_millis(1)).await;
        let banned = bench.server.ban_reason(peer(2)).is_some();
        assert_eq!(banned, round == 10, "after {round} requests over the limit");
        if round < 10 {
            assert_eq!(scoring.score(peer(2), START_MS), round * 10);
        }
        // The limiter's window is the server's own time: let a second pass.
        sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(
        bench.server.ban_reason(peer(2)).as_deref(),
        Some("Rate limit exceeded")
    );
}

#[tokio::test(start_paused = true)]
async fn the_forger_is_neither_scored_nor_banned_for_a_refusal() {
    let scoring = Arc::new(Scoring::default());
    let bench = Bench::scored(options(), Arc::clone(&scoring)).await;
    for _ in 0..6 {
        let mut raw = bench.raw(FORGER).await.unwrap();
        raw.hello().await;
        // A route the internal ones do not name: the answer is below 499 and the forger's socket
        // is kept.
        raw.request(2, RouteId::GetStatus, b"{".to_vec()).await;
        let _ = raw.next().await;
    }
    assert_eq!(bench.server.ban_reason(FORGER), None);
    assert_eq!(scoring.score(FORGER, START_MS), 0);
}

/// A block that a peer posted and the node refused for a failing head: the sender's source.
fn posting(ip: IpAddr, id: u8) -> Source {
    Source {
        ip,
        node_id: Some(node(id)),
    }
}

#[tokio::test(start_paused = true)]
async fn a_posted_block_the_node_refused_scores_the_sender_as_a_body_the_route_refuses() {
    let scoring = Arc::new(Scoring::default());
    let bench = Bench::scored(options(), Arc::clone(&scoring)).await;
    // The weight of a refusal below 499 (25), on the address and on the node id; the fourth
    // reaches the line and bans both, with the reason of the 400.
    for _ in 0..3 {
        bench.server.offend_refused_body(&posting(peer(2), 7));
        assert_eq!(bench.server.ban_reason(peer(2)), None);
    }
    assert_eq!(scoring.score(peer(2), START_MS), 75);
    assert_eq!(
        bench.server.offend_refused_body(&posting(peer(2), 7)),
        Sanction::Ban
    );
    let reason = VALIDATION_FAILED;
    assert_eq!(bench.server.ban_reason(peer(2)).as_deref(), Some(reason));
    assert_eq!(
        bench.server.node_ban_reason(node(7)).as_deref(),
        Some(reason)
    );
    assert!(bench.raw(peer(2)).await.is_none());
    // Another address and another node id are not touched.
    assert_eq!(bench.server.ban_reason(peer(3)), None);
    assert_eq!(bench.server.node_ban_reason(node(8)), None);
}

#[tokio::test(start_paused = true)]
async fn without_enforcement_a_posted_block_the_node_refused_bans_the_sender_at_once() {
    let rules = ScoreRules {
        enforce: false,
        ..ScoreRules::default()
    };
    let scoring = Arc::new(Scoring::new(rules));
    let bench = Bench::scored(options(), Arc::clone(&scoring)).await;
    bench.server.offend_refused_body(&posting(peer(2), 7));
    let reason = VALIDATION_FAILED;
    assert_eq!(bench.server.ban_reason(peer(2)).as_deref(), Some(reason));
    assert_eq!(
        bench.server.node_ban_reason(node(7)).as_deref(),
        Some(reason)
    );
    assert_eq!(scoring.score(peer(2), START_MS), 25);
}

/// The session of the one open socket the bench has.
fn only_session(bench: &Bench) -> SessionId {
    match bench.fakes.events.events().as_slice() {
        [(session, _, true)] => *session,
        other => panic!("one open socket expected: {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn a_posted_block_the_node_refused_ends_the_socket_it_came_on_and_the_close_adds_no_ban() {
    let bench = Bench::new().await;
    // A node that is synced: a socket that closes without an endpoint request would be banned.
    bench.fakes.node.set_first_synced(Some(SYNCED));
    let mut raw = bench.raw(peer(2)).await.unwrap();
    raw.hello().await;
    let session = only_session(&bench);
    assert_eq!(bench.server.sessions_of(peer(2)), [session]);
    bench
        .server
        .refuse_posted_block(&posting(peer(2), 7), session);
    assert_eq!(raw.next().await, Sent::Ended);
    sleep(Duration::from_millis(1)).await;
    assert!(bench.server.sessions_of(peer(2)).is_empty());
    // The offence is one refusal (25 of 100); the socket's own close bans nobody.
    assert_eq!(bench.server.ban_reason(peer(2)), None);
    assert_eq!(bench.server.node_ban_reason(node(7)), None);
    assert!(
        bench
            .fakes
            .events
            .events()
            .contains(&(session, peer(2), false))
    );
    // Another socket of the address is not touched by it.
    let mut other = bench.raw(peer(2)).await.unwrap();
    other.hello().await;
    other
        .request(2, RouteId::GetStatus, status_request(VERSION))
        .await;
    assert!(matches!(
        other.next().await,
        Sent::Binary(Message { id: 2, .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn a_socket_that_closed_already_or_is_the_forgers_is_left_alone_by_the_offence() {
    let bench = Bench::new().await;
    let mut raw = bench.raw(peer(2)).await.unwrap();
    raw.hello().await;
    // A session the server does not hold: the offence is scored, nothing else happens.
    bench
        .server
        .refuse_posted_block(&posting(peer(2), 7), SessionId(99));
    // The forger's socket is not ended, whatever the node says of a block it posted.
    let mut forger = bench.raw(FORGER).await.unwrap();
    forger.hello().await;
    let forger_session = bench
        .fakes
        .events
        .events()
        .into_iter()
        .find(|(_, ip, _)| *ip == FORGER)
        .map(|(session, ..)| session)
        .unwrap();
    bench
        .server
        .refuse_posted_block(&Source::address(FORGER), forger_session);
    forger
        .request(2, RouteId::GetStatus, status_request(VERSION))
        .await;
    assert!(matches!(
        forger.next().await,
        Sent::Binary(Message { id: 2, .. })
    ));
    raw.request(2, RouteId::GetStatus, status_request(VERSION))
        .await;
    assert!(matches!(
        raw.next().await,
        Sent::Binary(Message { id: 2, .. })
    ));
}

#[tokio::test(start_paused = true)]
async fn the_forger_is_neither_scored_nor_banned_for_a_posted_block_the_node_refused() {
    let scoring = Arc::new(Scoring::default());
    let bench = Bench::scored(options(), Arc::clone(&scoring)).await;
    for _ in 0..6 {
        bench.server.offend_refused_body(&Source::address(FORGER));
    }
    assert_eq!(bench.server.ban_reason(FORGER), None);
    assert_eq!(scoring.score(FORGER, START_MS), 0);
}

#[test]
fn an_offence_adds_to_the_address_the_node_id_and_the_subnet_and_the_kinds_add_up() {
    let bans = BanHammer::new(10, vec![FORGER]);
    let source = Source {
        ip: peer(2),
        node_id: Some(node(7)),
    };
    // Two refusals (50) and five invalid signatures (50) are 100: one board for every kind.
    for _ in 0..2 {
        assert_eq!(
            bans.offend(&source, Offence::Refused, "Validation failed", START_MS),
            Sanction::None
        );
    }
    for _ in 0..4 {
        bans.offend(&source, Offence::InvalidSignature, "x", START_MS);
    }
    assert!(!bans.is_banned(peer(2), START_MS));
    let last = bans.offend(&source, Offence::InvalidSignature, "Too many", START_MS);
    assert_eq!(last, Sanction::Ban);
    // The address and the node id are banned together, with the reason of the crossing.
    assert!(bans.is_banned(peer(2), START_MS) && bans.node_banned(node(7), START_MS));
    assert_eq!(bans.node_reason(node(7)).as_deref(), Some("Too many"));
    // Another address of the same node id kept its own score but the node id's is gone: it is
    // banned by the id at its handshake, and its address is free.
    assert!(!bans.is_banned(peer(3), START_MS));
    // The weights: a refusal 25, a 429 10, a failed handshake check 25.
    let scoring = bans.scoring();
    let other = Source::address(peer(9));
    bans.offend(&other, Offence::Refused, "r", START_MS);
    bans.offend(&other, Offence::RateLimited, "r", START_MS);
    bans.offend(&other, Offence::HandshakeRefused, "r", START_MS);
    assert_eq!(scoring.score(peer(9), START_MS), 60);
}

#[test]
fn an_offence_of_a_node_id_that_changes_address_still_bans_the_id() {
    let bans = BanHammer::new(10, vec![FORGER]);
    // Four refusals, each from another address of another block, all by one node id.
    for n in 0..4_u8 {
        let source = Source {
            ip: IpAddr::from([198, 51, 100 + n, 5]),
            node_id: Some(node(7)),
        };
        bans.offend(&source, Offence::Refused, "Validation failed", START_MS);
    }
    assert!(bans.node_banned(node(7), START_MS));
    // Only the id crossed its line: no address, and no block, is banned for it.
    for n in 0..4_u8 {
        let ip = IpAddr::from([198, 51, 100 + n, 5]);
        assert!(!bans.is_banned(ip, START_MS), "{ip}");
    }
}

#[test]
fn each_key_is_banned_for_its_own_score_alone() {
    let bans = BanHammer::new(10, vec![FORGER]);
    // Many addresses of one /24 add up in the block's score, each far under its own line: when
    // the block crosses, the block is banned, and the address that tipped it is not banned for
    // its own score, nor is the node id it holds.
    let block = |n: u8| IpAddr::from([198, 51, 100, n]);
    let mut sanctions = Vec::new();
    for n in 1..=20_u8 {
        let source = Source {
            ip: block(n),
            node_id: Some(node(n)),
        };
        sanctions.push(bans.offend(&source, Offence::Refused, "Validation failed", START_MS));
    }
    assert_eq!(sanctions.iter().filter(|s| **s == Sanction::Ban).count(), 1);
    assert!(bans.is_banned(block(200), START_MS), "the block is banned");
    assert_eq!(
        bans.scoring().score(block(20), START_MS),
        25,
        "the last address is at its own 25"
    );
    assert!(!bans.node_banned(node(20), START_MS));
    // A banned address's own entry is absent: the ban list holds the block alone.
    assert_eq!(bans.reason(block(20)).as_deref(), Some("Validation failed"));
}

#[test]
fn the_forgers_address_is_not_scored_by_the_ban_hammer() {
    let bans = BanHammer::new(10, vec![FORGER]);
    let source = Source {
        ip: FORGER,
        node_id: Some(node(1)),
    };
    for _ in 0..10 {
        assert_eq!(
            bans.offend(&source, Offence::Refused, "x", START_MS),
            Sanction::None
        );
    }
    assert_eq!(bans.scoring().score(FORGER, START_MS), 0);
    assert!(!bans.node_banned(node(1), START_MS));
}

#[tokio::test(start_paused = true)]
async fn a_499_keeps_the_socket_and_bans_nobody() {
    let bench = Bench::new().await;
    bench.fakes.node.set_booted(false);
    let session = bench.session(peer(2)).await;
    let refused = session.request(
        RouteId::GetStatus,
        status_request(VERSION),
        Duration::from_secs(5),
        0,
    );
    let refused = refused.await.unwrap_err().to_string();
    assert!(
        refused.contains(r#"{"error":"Unknown","message":"null"}"#),
        "{refused}"
    );
    let forger = bench.session(FORGER).await;
    let refused = forger.request(
        RouteId::GetSlotNumber,
        b"{}".to_vec(),
        Duration::from_secs(5),
        0,
    );
    let refused = refused.await.unwrap_err().to_string();
    assert!(
        refused.contains(r#"{"error":"Unknown","message":"App is not ready"}"#),
        "{refused}"
    );
    bench.fakes.node.set_booted(true);
    let answer = session.request(
        RouteId::GetStatus,
        status_request(VERSION),
        Duration::from_secs(5),
        0,
    );
    assert_eq!(answer.await, Ok(Vec::new()));
    assert_eq!(bench.server.ban_reason(peer(2)), None);
}

#[tokio::test(start_paused = true)]
async fn a_500_ends_the_socket_and_bans_with_the_reference_text_when_it_closes() {
    let bench = Bench::new().await;
    let broken = ServerRefusal::new(500, "the store failed");
    bench
        .fakes
        .handlers
        .answer(RouteId::GetStatus, StubAnswer::Refuse(broken));
    let mut raw = bench.raw(peer(2)).await.unwrap();
    raw.hello().await;
    raw.request(2, RouteId::GetStatus, status_request(VERSION))
        .await;
    assert_eq!(raw.next().await, Sent::Ended);
    sleep(Duration::from_millis(1)).await;
    let reason = bench.server.ban_reason(peer(2));
    assert_eq!(reason.as_deref(), Some("An internal server error occurred"));
}

#[tokio::test(start_paused = true)]
async fn a_new_socket_from_an_address_destroys_no_other_socket() {
    let bench = Bench::new().await;
    let mut older = bench.raw(peer(2)).await.unwrap();
    older.hello().await;
    let mut newer = bench.raw(peer(2)).await.unwrap();
    newer.hello().await;
    sleep(Duration::from_millis(1)).await;
    // Both sockets are open: nothing ended, and no close event was reported.
    let events = bench.fakes.events.events();
    assert!(events.iter().all(|(_, _, open)| *open), "{events:?}");
    assert_eq!(events.len(), 2);
    // The older socket still answers.
    older
        .request(2, RouteId::GetStatus, status_request(VERSION))
        .await;
    assert!(matches!(
        older.next().await,
        Sent::Binary(Message { id: 2, .. })
    ));
    assert_eq!(bench.server.ban_reason(peer(2)), None);
}

#[tokio::test(start_paused = true)]
async fn after_the_sync_a_socket_that_made_no_request_or_no_handshake_is_banned() {
    let bench = Bench::new().await;
    bench.fakes.node.set_first_synced(Some(SYNCED));
    let mut idle = bench.raw(peer(2)).await.unwrap();
    idle.hello().await;
    drop(idle);
    let mut busy = bench.raw(peer(3)).await.unwrap();
    busy.hello().await;
    busy.request(2, RouteId::GetStatus, status_request(VERSION))
        .await;
    assert!(matches!(
        busy.next().await,
        Sent::Binary(Message { id: 2, .. })
    ));
    drop(busy);
    // A socket that never sends its request head times out after 2 s.
    let (_quiet, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(4));
    sleep(Duration::from_secs(3)).await;
    let reason = |last| bench.server.ban_reason(peer(last));
    assert_eq!(
        reason(2).as_deref(),
        Some("Did not make an endpoint request")
    );
    assert_eq!(reason(3), None);
    assert_eq!(
        reason(4).as_deref(),
        Some("Failed to complete websocket handshake")
    );
}

#[tokio::test(start_paused = true)]
async fn a_plain_http_request_is_answered_404_and_banned() {
    let bench = Bench::new().await;
    let (mut client, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(2));
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    sleep(Duration::from_millis(1)).await;
    let reason = bench.server.ban_reason(peer(2));
    assert_eq!(reason.as_deref(), Some("Not a websocket connection"));
    // An upgrade to another path is dropped; the forger's address is never banned.
    let (mut client, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), FORGER);
    let upgrade = "GET /x HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    client.write_all(upgrade.as_bytes()).await.unwrap();
    assert_eq!(client.read(&mut [0; 16]).await.unwrap(), 0);
    let options = ServerOptions {
        ban_seconds: 0,
        ..options()
    };
    let quiet = Bench::with(options).await;
    let mut raw = quiet.raw(peer(2)).await.unwrap();
    raw.hello().await;
    raw.request(2, RouteId::GetSlotNumber, b"{}".to_vec()).await;
    assert_eq!(raw.next().await, Sent::Ended);
    assert_eq!(quiet.server.ban_reason(peer(2)), None);
    assert!(quiet.raw(peer(2)).await.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_request_head_still_unfinished_after_60_s_is_answered_400_and_banned() {
    let bench = Bench::new().await;
    bench.fakes.node.set_first_synced(Some(SYNCED));
    let (mut client, served) = tokio::io::duplex(64 * 1024);
    bench.server.accept(Box::new(served), peer(2));
    let start = tokio::time::Instant::now();
    // One byte every 1.5 s keeps each read within the 2 s socket timeout, and never ends the
    // head.
    let dribble = async {
        for byte in b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ".iter().cycle() {
            if client.write_all(&[*byte]).await.is_err() {
                break;
            }
            sleep(Duration::from_millis(1_500)).await;
        }
        start.elapsed()
    };
    let closed = tokio::time::timeout(Duration::from_secs(120), dribble).await;
    let closed = closed.expect("the server closes the connection");
    let window = Duration::from_secs(60)..=Duration::from_millis(61_500);
    assert!(window.contains(&closed), "{closed:?}");
    // The HTTP server's client error handler's answer: a bare 400, not Node's own 408.
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, b"HTTP/1.1 400 Bad Request\r\n\r\n");
    let reason = bench.server.ban_reason(peer(2));
    assert_eq!(
        reason.as_deref(),
        Some("Failed to complete websocket handshake")
    );
}

#[tokio::test(start_paused = true)]
async fn an_upgrade_header_other_than_websocket_alone_is_refused_400() {
    let bench = Bench::new().await;
    for upgrade in ["websocket, foo", "foo, websocket", "websocket2"] {
        let (mut client, served) = tokio::io::duplex(1024);
        bench.server.accept(Box::new(served), peer(3));
        let request = format!(
            "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: {upgrade}\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
            "{upgrade}"
        );
    }
    // A field sent twice is read as Node joins it, "websocket, websocket", "13, 13" or two keys
    // with ", " between them, which the library refuses as it would one such line.
    let fields = [
        ("Upgrade", "websocket"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ];
    for (twice, _) in fields {
        let (mut client, served) = tokio::io::duplex(1024);
        bench.server.accept(Box::new(served), peer(5));
        let mut request = String::from("GET / HTTP/1.1\r\nConnection: Upgrade\r\n");
        for (name, value) in fields {
            let times = if name == twice { 2 } else { 1 };
            for _ in 0..times {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        request.push_str("\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
            "{twice} twice"
        );
    }
    // The comparison ignores case, as the library's does.
    let (mut client, served) = tokio::io::duplex(1024);
    bench.server.accept(Box::new(served), peer(4));
    let request = "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\n\
                   Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    client.write_all(request.as_bytes()).await.unwrap();
    let mut answer = [0; 12];
    client.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 101");
}
