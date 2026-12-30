//! The inbound limits and the plugin chain: the inbound rate limiter's table and the forger's
//! exemption, the caps per /24 and /48, AwaitBlock with a stalled queue, the plugins' order with a
//! stub controller. The records of the earlier reference's class V31 are not run here: they stand
//! on that reference's chain and its driver is gone.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::node_services::{AwaitEnd, QueueState};
use heartwood_p2p::server::ServerOptions;
use heartwood_p2p::server::await_block::await_block;
use heartwood_p2p::server::ban_hammer::BanHammer;
use heartwood_p2p::server::caps::InboundCaps;
use heartwood_p2p::server::plugins::Plugins;
use heartwood_p2p::server::rate_limit::InboundLimiter;
use heartwood_p2p::server::seams::{ServerRefusal, SessionId, SocketClosed};
use heartwood_p2p::testing::server::{PeerCall, StubAnswer};
use heartwood_p2p_wire::RouteId;

use server_support::*;
use tokio::sync::watch;
use tokio::time::{Instant, sleep};

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

#[test]
fn the_server_options_keep_the_exact_forger_addresses_normalised() {
    let p2p = heartwood_p2p::P2pOptions {
        remote_access: ["127.0.0.1", "::ffff:127.0.0.1", "::1", "10.0.0.0/8"]
            .map(str::to_owned)
            .to_vec(),
        max_transactions_per_request: 7,
        ..heartwood_p2p::P2pOptions::default()
    };
    let options = ServerOptions::from_p2p(&p2p);
    let expected: Vec<IpAddr> = ["127.0.0.1", "127.0.0.1", "::1"]
        .iter()
        .map(|ip| ip.parse().unwrap())
        .collect();
    assert_eq!(options.remote_access, expected);
    assert_eq!((options.port, options.ban_seconds), (4002, 10));
    assert_eq!(options.max_transactions_per_request, 7);
    assert_eq!(options.await_block_bound, Duration::from_secs(8));
}

#[test]
fn the_inbound_table_limits_each_route_per_address() {
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    for (route, points, window) in [
        (RouteId::PostBlock, 2, 2_000),
        (RouteId::GetBlocks, 2, 1_000),
        (RouteId::GetPeers, 2, 1_000),
        (RouteId::GetUnconfirmedTransactions, 2, 1_000),
        (RouteId::GetStatus, 9, 1_000),
        (RouteId::GetCommonBlocks, 9, 1_000),
        (RouteId::PostTransactions, 25, 1_000),
    ] {
        let limiter = InboundLimiter::new(100, 25);
        for _ in 0..points {
            assert!(limiter.consume(peer(2), route, at(0)), "{route:?}");
        }
        assert!(
            !limiter.consume(peer(2), route, at(window - 1)),
            "{route:?}"
        );
        assert!(limiter.consume(peer(3), route, at(window - 1)), "{route:?}");
        assert!(limiter.consume(peer(2), route, at(window)), "{route:?}");
    }
    // Every route counts toward the global limit, the internal ones only toward it.
    let limiter = InboundLimiter::new(3, 0);
    assert!(limiter.consume(peer(2), RouteId::GetSlotNumber, at(0)));
    assert!(limiter.consume(peer(2), RouteId::GetSlotNumber, at(0)));
    assert!(limiter.consume(peer(2), RouteId::GetStatus, at(0)));
    assert!(!limiter.consume(peer(2), RouteId::GetStatus, at(999)));
    let posts = InboundLimiter::new(100, 0);
    let taken = (0..26).filter(|_| posts.consume(peer(2), RouteId::PostTransactions, at(0)));
    assert_eq!(taken.count(), 25);
}

#[test]
fn addresses_of_one_64_share_one_request_budget() {
    let start = Instant::now();
    let limiter = InboundLimiter::new(100, 25);
    let v6 = |last: u16| IpAddr::from([0x2001, 0xdb8, 1, 2, 0, 0, 0, last]);
    // getBlocks is 2 per second per source: three addresses of one /64 are one source.
    assert!(limiter.consume(v6(1), RouteId::GetBlocks, start));
    assert!(limiter.consume(v6(2), RouteId::GetBlocks, start));
    assert!(!limiter.consume(v6(3), RouteId::GetBlocks, start));
    // Another /64 has its own budget, and so has an IPv4 address.
    let next = IpAddr::from([0x2001, 0xdb8, 1, 3, 0, 0, 0, 1]);
    assert!(limiter.consume(next, RouteId::GetBlocks, start));
    assert!(limiter.consume(peer(2), RouteId::GetBlocks, start));
    assert!(limiter.consume(peer(3), RouteId::GetBlocks, start));
    assert!(limiter.consume(peer(2), RouteId::GetBlocks, start));
    assert!(!limiter.consume(peer(2), RouteId::GetBlocks, start));
}

fn plugins(fakes: &Fakes) -> (Plugins, Arc<BanHammer>) {
    let bans = Arc::new(BanHammer::new(10, vec![FORGER]));
    (fakes.plugins(options(), Arc::clone(&bans)), bans)
}

#[tokio::test(start_paused = true)]
async fn the_forger_is_exempt_from_the_limiter_and_others_are_refused_and_banned() {
    let fakes = Fakes::new();
    let (plugins, bans) = plugins(&fakes);
    let request = status_request(VERSION);
    for _ in 0..30 {
        let answer = plugins.handle(
            Some(RouteId::GetStatus),
            request.clone(),
            FORGER,
            SessionId(1),
            SocketClosed::never(),
        );
        assert_eq!(answer.await.result, Ok(Vec::new()));
    }
    // Nine requests a second pass; each one after is refused and scored ten points, so the ban
    // comes with the tenth refusal, not the first.
    for n in 0..19 {
        let answer = plugins.handle(
            Some(RouteId::GetStatus),
            request.clone(),
            peer(2),
            SessionId(2),
            SocketClosed::never(),
        );
        let answer = answer.await;
        assert_eq!(answer.result.is_ok(), n < 9);
        assert_eq!(answer.close, n >= 9);
        let banned = bans.reason(peer(2));
        assert_eq!(banned.is_some(), n == 18, "request {n}");
    }
    assert_eq!(bans.reason(peer(2)).as_deref(), Some("Rate limit exceeded"));
    assert_eq!(bans.reason(FORGER), None);
    // A refusal of the limiter bans through the hammer and is never a violation.
    assert_eq!(fakes.peers.violations(), []);
}

#[test]
fn the_caps_count_addresses_per_24_and_per_48() {
    let caps = InboundCaps::new(2);
    let v4 = |last: u8| IpAddr::from([198, 51, 100, last]);
    assert!(caps.admit(v4(1)) && caps.admit(v4(2)));
    assert!(!caps.admit(v4(3)), "a third address of the /24");
    assert!(
        caps.admit(v4(1)),
        "an address that holds a socket opens another"
    );
    assert!(caps.admit(IpAddr::from([198, 51, 101, 3])), "another /24");
    let mapped: IpAddr = "::ffff:198.51.100.4".parse().unwrap();
    assert!(
        !caps.admit(mapped),
        "an IPv4-mapped address counts in its /24"
    );
    caps.release(v4(2));
    assert!(caps.admit(v4(3)));
    let v6 = |text: &str| text.parse::<IpAddr>().unwrap();
    assert!(caps.admit(v6("2001:db8:1:1::1")) && caps.admit(v6("2001:db8:1:ffff::2")));
    assert!(
        !caps.admit(v6("2001:db8:1::3")),
        "a third address of the /48"
    );
    assert!(caps.admit(v6("2001:db8:2::3")), "another /48");
}

#[tokio::test(start_paused = true)]
async fn the_server_drops_a_connection_over_its_subnet_cap() {
    let bench = Bench::with(ServerOptions {
        max_same_subnet_peers: 1,
        ..options()
    })
    .await;
    let first = bench.raw(peer(2)).await;
    assert!(first.is_some());
    assert!(
        bench.raw(peer(3)).await.is_none(),
        "127.11.0.3 shares the /24"
    );
    assert!(bench.raw(IpAddr::from([127, 12, 0, 3])).await.is_some());
    drop(first);
    sleep(ms(10)).await;
    assert!(bench.raw(peer(3)).await.is_some());
}

#[tokio::test(start_paused = true)]
async fn await_block_waits_for_the_drain_at_most_its_bound() {
    let stalled = QueueState {
        new_block: true,
        running: true,
    };
    let (queue, reader) = watch::channel(stalled);
    let start = Instant::now();
    let never = SocketClosed::never;
    let outcome = await_block(reader.clone(), ms(8_000), never()).await;
    assert_eq!((outcome.end, outcome.waited), (AwaitEnd::Bound, ms(8_000)));
    assert_eq!(Instant::now() - start, ms(8_000));
    let waiting = tokio::spawn(await_block(reader.clone(), ms(8_000), never()));
    sleep(ms(300)).await;
    queue.send_replace(QueueState {
        new_block: true,
        running: false,
    });
    let outcome = waiting.await.unwrap();
    assert_eq!((outcome.end, outcome.waited), (AwaitEnd::Drained, ms(300)));
    assert_eq!(Instant::now() - start, ms(8_300));
    // The queue running outside newBlock, or newBlock with an idle queue: no wait.
    for state in [
        QueueState {
            new_block: false,
            running: true,
        },
        QueueState {
            new_block: true,
            running: false,
        },
    ] {
        queue.send_replace(state);
        let outcome = await_block(reader.clone(), ms(8_000), never()).await;
        assert_eq!((outcome.end, outcome.waited), (AwaitEnd::NoWait, ms(0)));
    }
    assert_eq!(Instant::now() - start, ms(8_300));
}

#[tokio::test(start_paused = true)]
async fn a_stalled_queue_holds_public_routes_for_8_s_and_not_the_internal_ones() {
    let fakes = Fakes::new();
    fakes.node.set_queue(QueueState {
        new_block: true,
        running: true,
    });
    let (plugins, _) = plugins(&fakes);
    let start = Instant::now();
    let answer = plugins.handle(
        Some(RouteId::GetSlotNumber),
        b"{}".to_vec(),
        FORGER,
        SessionId(1),
        SocketClosed::never(),
    );
    assert_eq!(answer.await.result, Ok(Vec::new()));
    assert_eq!(Instant::now() - start, Duration::ZERO);
    let answer = plugins.handle(
        Some(RouteId::GetStatus),
        status_request(VERSION),
        peer(2),
        SessionId(2),
        SocketClosed::never(),
    );
    assert_eq!(answer.await.result, Ok(Vec::new()));
    assert_eq!(Instant::now() - start, ms(8_000));
}

#[tokio::test(start_paused = true)]
async fn the_plugins_run_in_the_reference_order() {
    let refusal = |status: u16, message: &str| Err(ServerRefusal::new(status, message));
    let run = |fakes: Fakes, route, payload: Vec<u8>, ip| async move {
        let (plugins, bans) = plugins(&fakes);
        let answer =
            (plugins.handle(route, payload, ip, SessionId(1), SocketClosed::never())).await;
        (answer.result, bans.reason(ip), fakes)
    };
    // The allowlist comes before the codec.
    let (result, ban, _) = run(
        Fakes::new(),
        Some(RouteId::GetSlotNumber),
        heartwood_p2p_wire::internal::encode(&heartwood_p2p_wire::internal::SlotNumberRequest {
            timestamp: None,
        }),
        peer(2),
    )
    .await;
    assert_eq!(result, refusal(403, "IP unauthorised on internal route"));
    // One refusal is scored, not banned: it takes four of them to cross the line.
    assert_eq!(ban, None);
    // The payload limit comes before AwaitBlock, so a payload is not held through the wait, and
    // the limit before the codec.
    let fakes = Fakes::new();
    fakes.node.set_queue(QueueState {
        new_block: true,
        running: true,
    });
    let start = Instant::now();
    // A valid request, padded by a long version text past the route's payload limit.
    let padded = status_request(&"9".repeat(1_100));
    let (result, _, _) = run(fakes, Some(RouteId::GetStatus), padded, peer(2)).await;
    assert_eq!(
        result,
        refusal(
            413,
            "Payload content length greater than maximum allowed: 1024"
        )
    );
    assert_eq!(Instant::now() - start, ms(0));
    // The version gate before the schema.
    let old = heartwood_p2p_wire::messages::peer::GetCommonBlocksRequest {
        headers: Some(heartwood_p2p_wire::messages::shared::Headers {
            version: Some("1.0.0".to_owned()),
            ..Default::default()
        }),
        ..Default::default()
    };
    use heartwood_p2p_wire::messages::Proto;
    let (result, _, _) = run(
        Fakes::new(),
        Some(RouteId::GetCommonBlocks),
        old.encode(),
        peer(2),
    )
    .await;
    assert_eq!(result, refusal(400, "Validation failed (invalid version)"));
    // A known peer's version is recorded before readiness, which comes before the acceptance and
    // the handler; a 499 bans nobody.
    let fakes = Fakes::new();
    fakes.node.set_booted(false);
    fakes.peers.know(peer(2));
    let (result, ban, fakes) = run(
        fakes,
        Some(RouteId::GetStatus),
        status_request(VERSION),
        peer(2),
    )
    .await;
    assert_eq!((result, ban), (refusal(499, "App is not ready"), None));
    assert_eq!(
        fakes.peers.calls(),
        [PeerCall::Version(peer(2), VERSION.to_owned())]
    );
    assert!(fakes.handlers.requests().is_empty());
    // The acceptance before the handler, at the headers' port or the node's; the handler's
    // refusal below 499 bans with its message.
    let fakes = Fakes::new();
    fakes.handlers.answer(
        RouteId::GetStatus,
        StubAnswer::Refuse(ServerRefusal::new(400, "no")),
    );
    let (result, ban, fakes) = run(
        fakes,
        Some(RouteId::GetStatus),
        status_request(VERSION),
        peer(2),
    )
    .await;
    assert_eq!((result, ban), (refusal(400, "no"), None));
    assert_eq!(fakes.peers.calls(), [PeerCall::Accept(peer(2), 4002)]);
    assert_eq!(fakes.handlers.requests().len(), 1);
    // A path that names no route: 404, banned as "Not a websocket connection".
    let (result, ban, _) = run(Fakes::new(), None, Vec::new(), peer(2)).await;
    assert_eq!((result, ban), (refusal(404, "Not Found"), None));
}

#[tokio::test(start_paused = true)]
async fn a_post_over_the_limit_its_block_parameters_give_is_refused_before_the_wait() {
    use heartwood_p2p::node_services::NodeServices;
    use heartwood_p2p_wire::limits::{
        BlockParams, POST_REQUEST, post_block_limit, transactions_limit,
    };
    let largest = BlockParams::largest(Fakes::new().node.chain().milestones());
    let route_limit = usize::try_from(POST_REQUEST).unwrap();
    for (route, limit) in [
        (
            RouteId::PostTransactions,
            transactions_limit(40, largest.max_transaction_bytes),
        ),
        (
            RouteId::PostBlock,
            post_block_limit(largest.max_block_bytes()),
        ),
    ] {
        // Under the route's limit and one byte over the derived one: refused whatever the wait
        // would show, so it is refused at once while the block is processed.
        assert!(limit < route_limit, "{route:?}");
        let fakes = Fakes::new();
        fakes.node.set_queue(QueueState {
            new_block: true,
            running: true,
        });
        let (plugins, _bans) = plugins(&fakes);
        let start = Instant::now();
        let answer = plugins
            .handle(
                Some(route),
                vec![0; limit + 1],
                peer(2),
                SessionId(1),
                SocketClosed::never(),
            )
            .await;
        let message = format!("Payload content length greater than maximum allowed: {limit}");
        assert_eq!(answer.result, Err(ServerRefusal::new(413, message)));
        assert_eq!(Instant::now() - start, ms(0), "{route:?}");
        assert!(fakes.handlers.requests().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn refusals_ban_with_their_message_when_their_score_crosses_the_line() {
    // A refusal is 25 points and the line is 100: the fourth refusal bans, with its message; a
    // path that names no route is banned as "Not a websocket connection".
    let fakes = Fakes::new();
    let (plugins, bans) = plugins(&fakes);
    for n in 0..4 {
        let answer = plugins.handle(
            Some(RouteId::GetSlotNumber),
            Vec::new(),
            peer(2),
            SessionId(1),
            SocketClosed::never(),
        );
        let answer = answer.await;
        assert_eq!(
            answer.result,
            Err(ServerRefusal::new(403, "IP unauthorised on internal route"))
        );
        assert_eq!(bans.reason(peer(2)).is_some(), n == 3, "refusal {n}");
    }
    assert_eq!(
        bans.reason(peer(2)).as_deref(),
        Some("IP unauthorised on internal route")
    );
    for _ in 0..4 {
        let answer = plugins.handle(
            None,
            Vec::new(),
            peer(3),
            SessionId(2),
            SocketClosed::never(),
        );
        assert_eq!(
            answer.await.result,
            Err(ServerRefusal::new(404, "Not Found"))
        );
    }
    assert_eq!(
        bans.reason(peer(3)).as_deref(),
        Some("Not a websocket connection")
    );
    // The forger is never banned.
    assert_eq!(bans.reason(FORGER), None);
}

#[tokio::test(start_paused = true)]
async fn a_post_holds_at_most_the_pools_count_per_request_through_the_server() {
    use heartwood_p2p_wire::codecs::transactions::{
        PostTransactionsInput, post_transactions_encode_request,
    };
    let post = |count: u32| {
        post_transactions_encode_request(&PostTransactionsInput {
            transactions: (0..count)
                .map(|n| {
                    let mut bytes = vec![0x11; 40];
                    bytes[..4].copy_from_slice(&n.to_be_bytes());
                    bytes
                })
                .collect(),
            headers: Some(heartwood_p2p_wire::messages::shared::Headers {
                version: Some(VERSION.to_owned()),
                port: Some(4002),
                ..Default::default()
            }),
        })
    };
    // The default count of a request is 40 (the options of these tests): the 40th is taken by the
    // handler, the 41st is refused before it.
    for (count, refused) in [(40_u32, false), (41, true)] {
        let fakes = Fakes::new();
        let (plugins, _bans) = plugins(&fakes);
        let answer = plugins
            .handle(
                Some(RouteId::PostTransactions),
                post(count),
                peer(2),
                SessionId(1),
                SocketClosed::never(),
            )
            .await;
        assert_eq!(
            answer.result.is_err(),
            refused,
            "{count}: {:?}",
            answer.result
        );
        assert_eq!(fakes.handlers.requests().len(), usize::from(!refused));
        if refused {
            assert_eq!(
                answer.result,
                Err(ServerRefusal::new(400, "Validation failed"))
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_post_of_forty_is_taken_whatever_the_pools_count_and_a_higher_count_is_taken_too() {
    use heartwood_p2p_wire::codecs::transactions::{
        PostTransactionsInput, post_transactions_encode_request,
    };
    let post = |count: u32| {
        post_transactions_encode_request(&PostTransactionsInput {
            transactions: (0..count)
                .map(|n| {
                    let mut bytes = vec![0x11; 40];
                    bytes[..4].copy_from_slice(&n.to_be_bytes());
                    bytes
                })
                .collect(),
            headers: Some(heartwood_p2p_wire::messages::shared::Headers {
                version: Some(VERSION.to_owned()),
                port: Some(4002),
                ..Default::default()
            }),
        })
    };
    // A relay whose pool takes 10 per request still takes a peer's post of 40, the batch every
    // relay posts in; one whose pool takes 100 takes 100 from a peer.
    for (count_of_pool, count, refused) in [
        (10, 40_u32, false),
        (10, 41, true),
        (100, 100, false),
        (100, 101, true),
    ] {
        let fakes = Fakes::new();
        let bans = Arc::new(BanHammer::new(10, vec![FORGER]));
        let options = ServerOptions {
            max_transactions_per_request: count_of_pool,
            ..options()
        };
        let plugins = fakes.plugins(options, bans);
        let answer = plugins
            .handle(
                Some(RouteId::PostTransactions),
                post(count),
                peer(2),
                SessionId(1),
                SocketClosed::never(),
            )
            .await;
        let what = format!("{count} under {count_of_pool}");
        assert_eq!(
            answer.result.is_err(),
            refused,
            "{what}: {:?}",
            answer.result
        );
        assert_eq!(
            fakes.handlers.requests().len(),
            usize::from(!refused),
            "{what}"
        );
    }
}
