//! The share of the index's read connections that reads which cost the chain may hold: a search
//! that is not narrowed by a key (or starts deep in the list) and the routes that measure a
//! validator's history are "heavy". At most half of the connections serve heavy reads at once,
//! and one client has one heavy read in flight at a time; one more is answered `unavailable` at
//! once, so the other half stays free for every other request. Every request here is well formed.

mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::Context;
use heartwood_indexer::server::{ServerConfig, router};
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
    // The test clients are counted.
    config.clients.exempt = Vec::new();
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

    // The first client asks for a second heavy read, and a third client for its first: both are
    // answered `unavailable` at once, and do not wait for a connection.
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

    // The first client's second request and a third client's first are answered `unavailable` at
    // once, whatever their page is.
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
