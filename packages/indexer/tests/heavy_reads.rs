//! The share of the index's read connections that reads which cost the chain may hold: a search
//! that is not narrowed by a key (or starts deep in the list) and the routes that measure a
//! validator's history are "heavy". At most half of the connections serve heavy reads at once,
//! and one client has one heavy read in flight at a time: one more of a client is answered
//! `unavailable` at once, and one more beyond the places waits a short bounded time for a place,
//! so the other half stays free for every other request. Behind a trusted proxy each client the
//! proxy reports in `X-Forwarded-For` has its own share. Every request here is well formed.

mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use heartwood_indexer::budget::ANSWER_SHARE;
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::Context;
use heartwood_indexer::server::{ServerConfig, router};
use heartwood_primitives::Address;
use serde_json::{Value, json};
use support::*;
use tower::ServiceExt;

fn network() -> Value {
    json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } })
}

/// A context over the fixture's file with four read connections, as the server runs with.
fn four_connections(fixture: &Fixture) -> Arc<Context> {
    Arc::new(Context {
        network: Arc::clone(&fixture.context.network),
        milestones: Arc::clone(&fixture.context.milestones),
        software_version: fixture.context.software_version.clone(),
        release: fixture.context.release,
        reader: Reader::open(&fixture.path, 4).expect("a reader"),
        wake: None,
    })
}

fn request(from: &str, path: &str, body: &Value) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let address: SocketAddr = format!("{from}:40000").parse().expect("an address");
    request.extensions_mut().insert(ConnectInfo(address));
    request
}

/// An unfiltered search (a heavy read) on a connection from `peer` that says it comes from
/// `forwarded` (each item one `X-Forwarded-For` line).
fn search_via(peer: &str, forwarded: &[&str]) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/search/blocks")
        .header("content-type", "application/json");
    for line in forwarded {
        request = request.header("x-forwarded-for", *line);
    }
    let mut request = request
        .body(Body::from(network().to_string()))
        .expect("a request");
    let ip: IpAddr = peer.parse().expect("an address");
    let address = SocketAddr::new(ip, 40000);
    request.extensions_mut().insert(ConnectInfo(address));
    request
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

async fn status_of(app: axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.oneshot(request).await.expect("an answer");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("a body");
    (
        parts.status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Take `count` connections of the reader on threads that hold them until the returned sender
/// is dropped, and return once all of them are held.
fn hold_connections(context: &Arc<Context>, count: usize) -> mpsc::Sender<()> {
    let (release, wait) = mpsc::channel::<()>();
    let wait = Arc::new(std::sync::Mutex::new(wait));
    let (entered, ready) = mpsc::channel::<()>();
    for _ in 0..count {
        let context = Arc::clone(context);
        let wait = Arc::clone(&wait);
        let entered = entered.clone();
        std::thread::spawn(move || {
            let _ = context.reader.read(|_| {
                let _ = entered.send(());
                // Every thread waits for the sender to go.
                let _ = wait.lock().map(|wait| wait.recv());
                Ok(())
            });
        });
    }
    for _ in 0..count {
        ready.recv_timeout(Duration::from_secs(5)).expect("held");
    }
    release
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_clients_running_unfiltered_searches_leave_a_read_connection_for_a_third() {
    let mut fixture = Fixture::new("heavy-reads");
    let producer = actor();
    fixture.push(&BlockSpec::new(1, *producer.address.as_bytes(), Vec::new()));
    let context = four_connections(&fixture);
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    // The test clients are counted, and a heavy read waits a short time for a place.
    config.clients.exempt = Vec::new();
    config.heavy_wait = Duration::from_millis(200);
    let app = router(Arc::clone(&context), &config);

    // Every connection is busy: a request that is let in waits for one.
    let release = hold_connections(&context, 4);

    // Two clients each start an unfiltered search: both are let in and wait.
    let heavy = |from: &'static str| {
        let app = app.clone();
        tokio::spawn(async move {
            status_of(app, request(from, "/api/search/blocks", &network())).await
        })
    };
    let first = heavy("192.0.2.1");
    let second = heavy("192.0.2.2");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The first client asks for a second heavy read (answered `unavailable` at once), and a third
    // client for its first (answered `unavailable` after the short wait for a place): neither
    // waits for a connection.
    for from in ["192.0.2.1", "192.0.2.3"] {
        let started = Instant::now();
        let answered = tokio::time::timeout(
            Duration::from_secs(2),
            status_of(app.clone(), request(from, "/api/search/blocks", &network())),
        )
        .await
        .unwrap_or_else(|_| panic!("{from}: the heavy read over the share was left waiting"));
        assert_eq!(answered.0, StatusCode::SERVICE_UNAVAILABLE, "{from}");
        assert_eq!(answered.1["message"], "unavailable");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    // The third client's ordinary request is let in (it waits for a connection like the others)
    // and is answered as soon as the connections come back.
    let light = {
        let app = app.clone();
        tokio::spawn(async move {
            status_of(app, request("192.0.2.3", "/api/indexer/status", &network())).await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(release);
    let (status, _) = light.await.expect("the request ran");
    assert_eq!(status, StatusCode::OK);
    for waiting in [first, second] {
        let (status, body) = waiting.await.expect("the request ran");
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_holders_of_an_asset_take_a_place_for_heavy_reads_even_when_paged() {
    let mut fixture = Fixture::new("heavy-holders");
    let producer = actor();
    fixture.push(&BlockSpec::new(1, *producer.address.as_bytes(), Vec::new()));
    let context = four_connections(&fixture);
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    config.clients.exempt = Vec::new();
    config.heavy_wait = Duration::from_millis(200);
    let app = router(Arc::clone(&context), &config);
    let holders = |limit: u64, offset: u64| {
        let mut body = network();
        body["asset_id"] = json!("00".repeat(32));
        body["limit"] = json!(limit);
        body["offset"] = json!(offset);
        body
    };
    let release = hold_connections(&context, 4);

    // Two clients each ask for a short first page: both are let in (and wait for a connection).
    let waiting = |from: &'static str| {
        let app = app.clone();
        tokio::spawn(async move {
            status_of(app, request(from, "/api/asset/holders", &holders(1, 0))).await
        })
    };
    let first = waiting("192.0.2.1");
    let second = waiting("192.0.2.2");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The first client's second request and a third client's first are answered `unavailable`
    // (the second after the short wait for a place), whatever their page is.
    for (from, page) in [("192.0.2.1", holders(1, 0)), ("192.0.2.3", holders(50, 0))] {
        let answered = tokio::time::timeout(
            Duration::from_secs(2),
            status_of(app.clone(), request(from, "/api/asset/holders", &page)),
        )
        .await
        .unwrap_or_else(|_| panic!("{from}: the heavy read over the share was left waiting"));
        assert_eq!(answered.0, StatusCode::SERVICE_UNAVAILABLE, "{from}");
        assert_eq!(answered.1["message"], "unavailable");
    }
    drop(release);
    for waiting in [first, second] {
        // The route is not served on this network, but the request was let in and answered.
        let (status, _) = waiting.await.expect("the request ran");
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_key_history_and_the_declarations_take_the_place_for_heavy_reads_and_the_terms_do_not()
{
    let (_fixture, app, release) = held_server("heavy-histories", &[], Duration::ZERO);
    let someone = Address::from_bytes([7; 32]);
    let of = |path: &str, offset: u64| {
        let mut body = network();
        if path == "/account/keys" {
            body["account_identifier"] = json!({ "address": text(&someone) });
        } else {
            body["validator_identifier"] = json!({ "name": "nobody" });
            body["offset"] = json!(offset);
        }
        (format!("/api{path}"), body)
    };
    let ask = |from: &str, path: &str, offset| {
        let (path, body) = of(path, offset);
        request(from, &path, &body)
    };
    let mut waiting = Vec::new();
    for (from, path) in [
        ("192.0.2.1", "/account/keys"),
        ("192.0.2.2", "/validator/declarations"),
    ] {
        // The client's first is let in, and its second of either route is not; a third client
        // finds both places taken.
        waiting.push(let_in(&app, ask(from, path, 0), path).await);
        for again in ["/account/keys", "/validator/declarations"] {
            refused_at_once(&app, ask(from, again, 0), again).await;
        }
        // A first page of the terms is no heavy read, a deep one is.
        waiting.push(let_in(&app, ask(from, "/validator/terms", 999), "the terms").await);
        refused_at_once(&app, ask(from, "/validator/terms", 1_000), "deep terms").await;
    }
    refused_at_once(&app, ask("192.0.2.3", "/account/keys", 0), "a third").await;
    drop(release);
    for waiting in waiting {
        let (status, _) = waiting.await.expect("the request ran");
        assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
}

/// Give `account` a key of 1,952 bytes in each of `events` transactions of block 1, at the
/// positions after `first`.
fn rotate(fixture: &Fixture, account: &Address, first: u32, events: u32) {
    let connection = rusqlite::Connection::open(&fixture.path).expect("the index");
    let account = hex(account.as_bytes());
    let numbers = format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {events})"
    );
    connection
        .execute_batch(&format!(
            "BEGIN;
             INSERT INTO transactions {numbers} SELECT 1, {first} + i, randomblob(32), 1, 6,
                 'KEY_ROTATE', x'{account}', zeroblob(8), zeroblob(16), '', 0, x'00' FROM n;
             INSERT INTO key_events {numbers} SELECT 1, {first} + i, 0, x'{account}',
                 'account_key_rotated', randomblob(32), zeroblob(1952), NULL, NULL FROM n;
             COMMIT;"
        ))
        .expect("the events");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_large_answers_a_client_has_not_taken_yet_are_bounded() {
    let mut fixture = Fixture::new("held-answers");
    let producer = actor();
    fixture.push(&BlockSpec::new(1, *producer.address.as_bytes(), Vec::new()));
    let (large, small) = (Address::from_bytes([7; 32]), Address::from_bytes([8; 32]));
    rotate(&fixture, &large, 1_000, 1_200);
    rotate(&fixture, &small, 10_000, 20);
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    config.clients.exempt = Vec::new();
    let app = router(four_connections(&fixture), &config);
    let ask = |from: &str, of: &Address| {
        let mut body = network();
        body["account_identifier"] = json!({ "address": text(of) });
        body["include_keys"] = json!(true);
        app.clone()
            .oneshot(request(from, "/api/account/keys", &body))
    };
    // Without a page the answer is the first 1,000 events, and a client that takes none of its
    // answers gets as many as its share holds.
    let mut held = Vec::new();
    let mut length = 0;
    while (held.len() + 1) * length <= ANSWER_SHARE {
        let answer = ask("192.0.2.1", &large).await.expect("an answer");
        assert_eq!(answer.status(), StatusCode::OK, "after {}", held.len());
        let bytes = answer.headers()["content-length"]
            .to_str()
            .expect("a length");
        length = bytes.parse::<usize>().expect("a number");
        held.push(answer);
    }
    assert!(length > 4_000_000 && held.len() == 7, "{length}");
    // One more is refused; it still gets small answers, and another client gets its own.
    let again = ask("192.0.2.1", &large).await.expect("an answer");
    assert_eq!(again.status(), StatusCode::SERVICE_UNAVAILABLE);
    let light = ask("192.0.2.1", &small).await.expect("an answer");
    assert_eq!(light.status(), StatusCode::OK);
    let other = ask("192.0.2.2", &large).await.expect("an answer");
    assert_eq!(other.status(), StatusCode::OK);
    // Taken, it is the whole answer, and its bytes are free again; so are those of one dropped.
    let taken = held.pop().expect("an answer").into_body();
    let taken = to_bytes(taken, usize::MAX).await.expect("a body");
    assert_eq!(taken.len(), length);
    let taken: Value = serde_json::from_slice(&taken).expect("JSON");
    assert_eq!(taken["events"].as_array().map(Vec::len), Some(1_000));
    assert_eq!(taken["total_count"], json!(1_200));
    drop(ask("192.0.2.1", &large).await.expect("an answer"));
    let last = ask("192.0.2.1", &large).await.expect("an answer");
    assert_eq!(last.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_refusals_of_one_client_take_its_share_and_leave_the_work_places() {
    let mut fixture = Fixture::new("early-refusal-share");
    let producer = actor();
    fixture.push(&BlockSpec::new(1, *producer.address.as_bytes(), Vec::new()));
    let context = four_connections(&fixture);
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    config.clients.exempt = Vec::new();
    // As many work places as the client's share and one more.
    config.max_in_flight = 4;
    let app = router(Arc::clone(&context), &config);
    let release = hold_connections(&context, 4);

    // A route of the asset release with a content type that is not JSON reads the index before
    // it is refused: the client's first three wait for a connection, the fourth is over its share.
    let refused = || {
        let mut request = request("192.0.2.1", "/api/asset/holders", &network());
        let text = axum::http::HeaderValue::from_static("text/plain");
        request.headers_mut().insert("content-type", text);
        status_of(app.clone(), request)
    };
    let waiting: Vec<_> = (0..3).map(|_| tokio::spawn(refused())).collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let over = tokio::time::timeout(Duration::from_secs(2), refused()).await;
    let (status, body) = over.expect("the refusal over the share was left waiting");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["message"], "unavailable");

    // Another client's ordinary request still finds a work place and is served.
    let light = tokio::spawn(status_of(
        app.clone(),
        request("192.0.2.2", "/api/indexer/status", &network()),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(release);
    assert_eq!(light.await.expect("the request ran").0, StatusCode::OK);
    for waiting in waiting {
        let (_, body) = waiting.await.expect("the refusal ran");
        assert_eq!(body["message"], "route_not_found");
    }
}

/// A server over a fresh fixture with four read connections (two places for heavy reads), every
/// client counted, the trusted proxies `proxies` and the wait for a place `wait`; and the four
/// connections held, so that every request let in waits for one.
fn held_server(
    name: &str,
    proxies: &[&str],
    wait: Duration,
) -> (Fixture, axum::Router, mpsc::Sender<()>) {
    let mut fixture = Fixture::new(name);
    let producer = actor();
    fixture.push(&BlockSpec::new(1, *producer.address.as_bytes(), Vec::new()));
    let context = four_connections(&fixture);
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    config.clients.exempt = Vec::new();
    config.clients.trusted_proxies = proxies.iter().map(|text| address(text)).collect();
    config.heavy_wait = wait;
    let app = router(Arc::clone(&context), &config);
    let release = hold_connections(&context, 4);
    (fixture, app, release)
}

type Waiting = tokio::task::JoinHandle<(StatusCode, Value)>;

/// Send `request` and check, half a second later, that it was let in: it is still waiting for a
/// connection of the index.
async fn let_in(app: &axum::Router, request: Request<Body>, what: &str) -> Waiting {
    let waiting = tokio::spawn(status_of(app.clone(), request));
    tokio::time::sleep(Duration::from_millis(500)).await;
    if waiting.is_finished() {
        let answered = waiting.await.expect("the request ran");
        panic!("{what}: answered at once, not let in: {answered:?}");
    }
    waiting
}

/// Send `request` and check that it is answered `unavailable` within a second.
async fn refused_at_once(app: &axum::Router, request: Request<Body>, what: &str) {
    let answered = tokio::time::timeout(Duration::from_secs(1), status_of(app.clone(), request))
        .await
        .unwrap_or_else(|_| panic!("{what}: left waiting"));
    assert_eq!(answered.0, StatusCode::SERVICE_UNAVAILABLE, "{what}");
    assert_eq!(answered.1["message"], "unavailable", "{what}");
}

/// Release the held connections and check that every request that was let in is served.
async fn served(release: mpsc::Sender<()>, waiting: Vec<Waiting>) {
    drop(release);
    for waiting in waiting {
        let (status, body) = waiting.await.expect("the request ran");
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_a_listed_proxy_each_forwarded_client_has_its_own_heavy_read() {
    let (_fixture, app, release) = held_server("proxy-listed", &["127.0.0.1"], Duration::ZERO);
    // Two users of one proxy on the machine: each has its own heavy read.
    let first = let_in(&app, search_via("127.0.0.1", &["198.51.100.1"]), "user 1").await;
    let second = let_in(&app, search_via("127.0.0.1", &["198.51.100.2"]), "user 2").await;
    // The client is the nearest address that is not a listed proxy: what a user wrote itself
    // in front of the proxy's line does not make it another client.
    let again = search_via("127.0.0.1", &["203.0.113.50", "198.51.100.1"]);
    refused_at_once(&app, again, "user 1's second heavy read").await;
    served(release, vec![first, second]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_byte_over_ascii_in_the_users_line_does_not_make_a_proxied_user_the_proxy() {
    let (_fixture, app, release) = held_server("proxy-odd-byte", &["127.0.0.1"], Duration::ZERO);
    let first = let_in(&app, search_via("127.0.0.1", &["198.51.100.1"]), "user 1").await;
    // User 1 writes a line with a byte over 0x7f, and the proxy appends user 1's address to that
    // same line: the request is still user 1's, and over its share.
    let mut odd = search_via("127.0.0.1", &[]);
    let line =
        axum::http::HeaderValue::from_bytes(b"203.0.113.\xff, 198.51.100.1").expect("a line");
    odd.headers_mut().append("x-forwarded-for", line);
    refused_at_once(&app, odd, "user 1 behind an odd byte").await;
    served(release, vec![first]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unlisted_proxys_forwarded_for_is_ignored() {
    let (_fixture, app, release) = held_server("proxy-unlisted", &["10.0.0.1"], Duration::ZERO);
    // Through the listed proxy, two users each have their heavy read...
    let first = let_in(&app, search_via("10.0.0.1", &["198.51.100.1"]), "listed 1").await;
    let second = let_in(&app, search_via("10.0.0.1", &["198.51.100.2"]), "listed 2").await;
    served(release, vec![first, second]).await;

    // ...but through a proxy that is not listed, the header counts for nothing: every request is
    // the proxy's, and its second heavy read is over its share whatever it forwards.
    let (_fixture, app, release) = held_server("proxy-unlisted-2", &["10.0.0.1"], Duration::ZERO);
    let first = let_in(
        &app,
        search_via("10.0.0.2", &["198.51.100.1"]),
        "unlisted 1",
    )
    .await;
    let other = search_via("10.0.0.2", &["198.51.100.2"]);
    refused_at_once(&app, other, "unlisted 2").await;
    // A client that names a listed proxy in its own header is still only itself.
    let spoofed = search_via("10.0.0.2", &["198.51.100.3", "10.0.0.1"]);
    refused_at_once(&app, spoofed, "unlisted, naming the listed proxy").await;
    served(release, vec![first]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listed_proxy_counts_in_its_ipv4_mapped_form_too() {
    // A connection in the IPv4-mapped form from a proxy listed in the plain form.
    let (_fixture, app, release) = held_server("proxy-mapped", &["127.0.0.1"], Duration::ZERO);
    let first = let_in(
        &app,
        search_via("::ffff:127.0.0.1", &["198.51.100.1"]),
        "mapped 1",
    )
    .await;
    let second = let_in(
        &app,
        search_via("::ffff:127.0.0.1", &["198.51.100.2"]),
        "mapped 2",
    )
    .await;
    // A forwarded client in the mapped form is the same client as in the plain form.
    let same = search_via("127.0.0.1", &["::ffff:198.51.100.1"]);
    refused_at_once(&app, same, "user 1 in the mapped form").await;
    served(release, vec![first, second]).await;

    // A plain connection from a proxy listed in the mapped form.
    let listed = ["::ffff:10.0.0.1"];
    let (_fixture, app, release) = held_server("proxy-mapped-2", &listed, Duration::ZERO);
    let first = let_in(&app, search_via("10.0.0.1", &["198.51.100.1"]), "plain 1").await;
    let second = let_in(&app, search_via("10.0.0.1", &["198.51.100.2"]), "plain 2").await;
    served(release, vec![first, second]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_third_heavy_read_waits_for_a_place_and_gets_it_when_one_frees() {
    let wait = Duration::from_secs(5);
    let (_fixture, app, release) = held_server("heavy-wait", &[], wait);
    let first = let_in(&app, search_via("192.0.2.1", &[]), "client 1").await;
    let second = let_in(&app, search_via("192.0.2.2", &[]), "client 2").await;
    // Both places are taken: a third client's heavy read waits for one instead of a refusal.
    let third = let_in(&app, search_via("192.0.2.3", &[]), "client 3").await;
    // While it waits it holds its client's one heavy read.
    refused_at_once(&app, search_via("192.0.2.3", &[]), "client 3's second").await;
    // The connections come back: the first two end, and the third gets a place and is served.
    served(release, vec![first, second, third]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_heavy_read_that_finds_no_place_in_its_wait_is_refused_after_the_bound() {
    let wait = Duration::from_millis(700);
    let (_fixture, app, release) = held_server("heavy-bound", &[], wait);
    let first = let_in(&app, search_via("192.0.2.1", &[]), "client 1").await;
    let second = let_in(&app, search_via("192.0.2.2", &[]), "client 2").await;
    let started = Instant::now();
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(5),
        status_of(app.clone(), search_via("192.0.2.3", &[])),
    )
    .await
    .expect("the wait is bounded");
    let waited = started.elapsed();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["message"], "unavailable");
    assert!(
        waited >= wait,
        "refused after {waited:?}, before the wait of {wait:?}"
    );
    assert!(waited < Duration::from_secs(4), "refused after {waited:?}");
    served(release, vec![first, second]).await;
}

#[test]
fn a_repeated_search_counts_its_range_once_per_tip() {
    use heartwood_indexer::writer::Tip;
    let fixture = Fixture::new("heavy-counts");
    let reader = &fixture.context.reader;
    let at = |height: u32| Tip {
        height,
        id: [height as u8; 32],
        timestamp: 0,
    };
    let counted = std::cell::Cell::new(0_u32);
    let count = |total: u64| {
        counted.set(counted.get() + 1);
        Ok::<u64, ()>(total)
    };
    assert_eq!(reader.cached_count(at(5), "a".into(), || count(7)), Ok(7));
    // The same search at the same tip is not counted again; the first total stands.
    assert_eq!(reader.cached_count(at(5), "a".into(), || count(9)), Ok(7));
    assert_eq!(counted.get(), 1);
    // Another search is counted on its own.
    assert_eq!(reader.cached_count(at(5), "b".into(), || count(3)), Ok(3));
    assert_eq!(counted.get(), 2);
    // A new tip counts again, and an older one than the newest seen is never remembered.
    assert_eq!(reader.cached_count(at(6), "a".into(), || count(8)), Ok(8));
    assert_eq!(reader.cached_count(at(5), "a".into(), || count(1)), Ok(1));
    assert_eq!(reader.cached_count(at(5), "a".into(), || count(2)), Ok(2));
    assert_eq!(counted.get(), 5);
    // A failed count is not remembered.
    assert_eq!(
        reader.cached_count(at(6), "c".into(), || Err::<u64, ()>(())),
        Err(())
    );
    assert_eq!(reader.cached_count(at(6), "c".into(), || count(4)), Ok(4));
    // The same total is served from memory at the same tip.
    assert_eq!(reader.cached_count(at(6), "a".into(), || count(99)), Ok(8));
}
