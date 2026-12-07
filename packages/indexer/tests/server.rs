//! The HTTP server of the routes: the router called in process with `tower`, and one real
//! listener started and stopped on a loopback port. Every request is well formed, or an ordinary
//! refusal of one (a wrong method, a content type that is not JSON, an unknown path).

mod support;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use heartwood_indexer::server::{ServerConfig, router, start};
use serde_json::{Value, json};
use support::*;
use tower::ServiceExt;

fn two_blocks(name: &str) -> (Fixture, Actor) {
    let mut fixture = Fixture::new(name);
    let (alice, producer) = (actor(), actor());
    let issue = genesis_transaction(&[(&alice, 1_000_000)]);
    fixture.push(&BlockSpec::new(
        1,
        *producer.address.as_bytes(),
        vec![issue],
    ));
    let mut spec = BlockSpec::new(2, *producer.address.as_bytes(), Vec::new());
    spec.payout = 90;
    fixture.push(&spec);
    (fixture, alice)
}

fn post(path: &str, content_type: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", content_type)
        .body(Body::from(body.to_string()))
        .expect("a request")
}

async fn send(
    app: axum::Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let response = app.oneshot(request).await.expect("an answer");
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX).await.expect("a body");
    (
        parts.status,
        parts.headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn network() -> Value {
    json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } })
}

#[tokio::test]
async fn a_request_goes_through_the_edge_to_the_route_and_back() {
    let (fixture, _) = two_blocks("server-route");
    let config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    let app = router(Arc::new(fixture.context), &config);
    let (status, headers, body) = send(
        app.clone(),
        post(
            "/api/search/blocks",
            "application/json; charset=utf-8",
            &network(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/json; charset=utf-8");
    assert_eq!(body["total_count"], 2);
    assert_eq!(body["block_identifier"]["index"], 2);

    // The ordinary refusals: another path, a route of the relay, a method, a content type.
    let (status, _, body) = send(
        app.clone(),
        post("/api/nothing", "application/json", &network()),
    )
    .await;
    assert_eq!(
        (status, body["message"].as_str()),
        (StatusCode::NOT_FOUND, Some("route_not_found"))
    );
    let (status, _, body) = send(
        app.clone(),
        post("/elsewhere/search/blocks", "application/json", &network()),
    )
    .await;
    assert_eq!(
        (status, body["message"].as_str()),
        (StatusCode::NOT_FOUND, Some("route_not_found"))
    );
    let (status, _, body) = send(
        app.clone(),
        post("/api/validator/list", "application/json", &network()),
    )
    .await;
    assert_eq!(
        (status.as_u16(), body["details"]["served_by"].as_str()),
        (501, Some("relay"))
    );
    let get = Request::builder()
        .method("GET")
        .uri("/api/search/blocks")
        .body(Body::empty())
        .expect("a request");
    let (status, headers, body) = send(app.clone(), get).await;
    assert_eq!(
        (status.as_u16(), body["message"].as_str()),
        (405, Some("method_not_allowed"))
    );
    assert_eq!(headers["allow"], "POST");
    let (status, _, body) = send(app, post("/api/search/blocks", "text/plain", &network())).await;
    assert_eq!(
        (status.as_u16(), body["message"].as_str()),
        (415, Some("unsupported_media_type"))
    );
}

#[tokio::test]
async fn a_route_of_the_asset_release_is_not_found_before_the_content_type_is_judged() {
    let (fixture, _) = two_blocks("server-gated");
    let config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    let app = router(Arc::new(fixture.context), &config);
    for path in ["/api/asset/holders", "/api/lock/list", "/api/swap/list"] {
        let (status, _, body) = send(app.clone(), post(path, "text/plain", &network())).await;
        assert_eq!(
            (status.as_u16(), body["message"].as_str()),
            (404, Some("route_not_found")),
            "{path}"
        );
    }
    // A route that does not depend on a feature still refuses the content type.
    let (status, _, body) = send(app, post("/api/search/blocks", "text/plain", &network())).await;
    assert_eq!(
        (status.as_u16(), body["message"].as_str()),
        (415, Some("unsupported_media_type"))
    );
}

#[tokio::test]
async fn a_server_binds_answers_over_a_socket_and_stops() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (fixture, _) = two_blocks("server-socket");
    let config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    let handle = start(
        Arc::new(fixture.context),
        config,
        &tokio::runtime::Handle::current(),
    )
    .expect("a server");
    let address = handle.local_addr();
    let body = network().to_string();
    let request = format!(
        "POST /api/indexer/status HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("a connection");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("an answer");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains("\"chain_id\":27668"), "{answer}");
    handle.stop().await;
    assert!(tokio::net::TcpStream::connect(address).await.is_err());
}

// ---- the event stream over a socket --------------------------------------------------------------

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// An ordinary `GET` with optional extra header lines (each ends in CRLF).
async fn get(address: std::net::SocketAddr, path: &str, headers: &str) -> TcpStream {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n{headers}\r\n");
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    stream
}

/// Read from `stream` until the text holds `needle`, or fail after `seconds`.
async fn read_until(stream: &mut TcpStream, needle: &str, seconds: u64) -> String {
    let mut text = String::new();
    let mut buffer = [0_u8; 4096];
    let waiting = async {
        while !text.contains(needle) {
            let read = stream.read(&mut buffer).await.expect("a read");
            assert!(read > 0, "the stream ended before {needle:?}: {text}");
            text.push_str(&String::from_utf8_lossy(buffer.get(..read).expect("bytes")));
        }
    };
    tokio::time::timeout(Duration::from_secs(seconds), waiting)
        .await
        .unwrap_or_else(|_| panic!("no {needle:?} in {seconds} s: {text}"));
    text
}

fn started(name: &str, config: ServerConfig) -> (Fixture, heartwood_indexer::server::ServerHandle) {
    let (fixture, _) = two_blocks(name);
    // The server reads through its own context over the same file.
    let handle = start(
        Arc::new(fixture.serving_context()),
        config,
        &tokio::runtime::Handle::current(),
    )
    .expect("a server");
    (fixture, handle)
}

#[tokio::test]
async fn the_event_stream_sends_the_saved_events_and_then_each_new_block() {
    let (mut fixture, handle) = started(
        "server-events",
        ServerConfig::new(([127, 0, 0, 1], 0).into()),
    );
    let address = handle.local_addr();
    // From the beginning of the log: the genesis block and its transaction come first.
    let mut stream = get(address, "/api/events?after=0", "").await;
    let text = read_until(&mut stream, "id: 3\n", 5).await;
    let head = text
        .split("\r\n\r\n")
        .next()
        .expect("a head")
        .to_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains("content-type: text/event-stream"), "{head}");
    assert!(head.contains("cache-control: no-cache"), "{head}");
    assert!(text.contains("id: 1\nevent: block.applied\n"), "{text}");
    assert!(
        text.contains("id: 2\nevent: transaction.applied\n"),
        "{text}"
    );
    // A block saved now is sent after its data is in the file.
    let producer = actor();
    let mut spec = BlockSpec::new(3, *producer.address.as_bytes(), Vec::new());
    spec.payout = 90;
    fixture
        .index
        .apply(&record(&spec), |_| Ok(()))
        .expect("a block");
    let text = read_until(&mut stream, "\"index\":3", 5).await;
    assert!(text.contains("event: block.applied"), "{text}");
    handle.stop().await;
}

#[tokio::test]
async fn a_client_resumes_from_the_last_event_id_it_sends() {
    let (_fixture, handle) = started(
        "server-resume",
        ServerConfig::new(([127, 0, 0, 1], 0).into()),
    );
    let address = handle.local_addr();
    let mut stream = get(address, "/api/events", "Last-Event-ID: 2\r\n").await;
    let text = read_until(&mut stream, "id: 3\n", 5).await;
    let body = text.split("\r\n\r\n").nth(1).expect("a body");
    assert!(
        !body.contains("id: 1\n") && !body.contains("id: 2\n"),
        "{text}"
    );
    // The header wins over the query parameter.
    let mut stream = get(address, "/api/events?after=0", "Last-Event-ID: 2\r\n").await;
    let text = read_until(&mut stream, "id: 3\n", 5).await;
    assert!(!text.contains("id: 1\n"), "{text}");
    // An id newer than the newest event is a `reset` first.
    let mut stream = get(address, "/api/events?after=999", "").await;
    let text = read_until(&mut stream, "event: reset\n", 5).await;
    assert!(text.contains("\"newest_id\":"), "{text}");
    handle.stop().await;
}

#[tokio::test]
async fn a_request_that_names_the_stream_epoch_gets_a_hello_and_another_epoch_a_reset() {
    let (fixture, handle) = started(
        "server-epoch",
        ServerConfig::new(([127, 0, 0, 1], 0).into()),
    );
    let address = handle.local_addr();
    let epoch = heartwood_indexer::sse::epoch_text(fixture.index.stream_epoch().unwrap());
    // The epoch the client holds: `hello` first, then the events after the id it sends.
    let path = format!("/api/events?epoch={epoch}");
    let mut stream = get(address, &path, "Last-Event-ID: 2\r\n").await;
    let text = read_until(&mut stream, "id: 3\n", 5).await;
    let body = text.split("\r\n\r\n").nth(1).expect("a body");
    assert!(
        body.contains(&format!(
            "event: hello\ndata: {{\"epoch\":\"{epoch}\",\"oldest_id\":1,\"newest_id\":3}}\n\n"
        )),
        "{text}"
    );
    assert!(!body.contains("event: reset"), "{text}");
    // An empty `epoch`: the same.
    let mut stream = get(address, "/api/events?epoch=", "Last-Event-ID: 2\r\n").await;
    let text = read_until(&mut stream, "id: 3\n", 5).await;
    assert!(text.contains("event: hello\n"), "{text}");
    // `epoch` with no `=` is empty too.
    let mut stream = get(address, "/api/events?epoch", "Last-Event-ID: 2\r\n").await;
    let text = read_until(&mut stream, "id: 3\n", 5).await;
    assert!(text.contains("event: hello\n"), "{text}");
    // The epoch of another file (the same chain built again): `hello`, then `reset`, and no replay.
    let (other, other_handle) = started(
        "server-epoch-other",
        ServerConfig::new(([127, 0, 0, 1], 0).into()),
    );
    let stale = heartwood_indexer::sse::epoch_text(other.index.stream_epoch().unwrap());
    assert_ne!(stale, epoch);
    let path = format!("/api/events?epoch={stale}");
    let mut stream = get(address, &path, "Last-Event-ID: 2\r\n").await;
    let text = read_until(&mut stream, "event: reset\n", 5).await;
    assert!(text.contains("event: hello\n"), "{text}");
    assert!(text.find("event: hello").unwrap() < text.find("event: reset").unwrap());
    assert!(!text.contains("id: 3\n"), "{text}");
    // A request without `epoch` has no `hello`.
    let mut stream = get(address, "/api/events?after=0", "").await;
    let text = read_until(&mut stream, "id: 3\n", 5).await;
    assert!(!text.contains("event: hello"), "{text}");
    other_handle.stop().await;
    handle.stop().await;
}

#[tokio::test]
async fn a_post_to_the_event_route_is_method_not_allowed() {
    let (_fixture, handle) = started(
        "server-events-refuse",
        ServerConfig::new(([127, 0, 0, 1], 0).into()),
    );
    let address = handle.local_addr();
    // A POST to it is `method_not_allowed`, with the method that is allowed.
    let body = network().to_string();
    let request = format!(
        "POST /api/events HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("an answer");
    assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");
    assert!(answer.to_lowercase().contains("allow: get"), "{answer}");
    assert!(answer.contains("method_not_allowed"), "{answer}");
    handle.stop().await;
}

#[tokio::test]
async fn streams_are_capped_and_a_stop_ends_the_streams_that_are_open() {
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    config.max_streams = 1;
    let (_fixture, handle) = started("server-streams", config);
    let address = handle.local_addr();
    let mut first = get(address, "/api/events", "").await;
    // The first stream is open once its head is back.
    read_until(&mut first, "\r\n\r\n", 5).await;
    let mut second = get(address, "/api/events", "Connection: close\r\n").await;
    let mut answer = String::new();
    second.read_to_string(&mut answer).await.expect("an answer");
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    // The stop does not wait for the open stream to be closed by its client.
    let started_at = std::time::Instant::now();
    handle.stop().await;
    assert!(
        started_at.elapsed() < Duration::from_secs(5),
        "the stop took {:?}",
        started_at.elapsed()
    );
    let mut rest = Vec::new();
    first
        .read_to_end(&mut rest)
        .await
        .expect("the end of the stream");
}

#[tokio::test]
async fn a_connection_that_does_nothing_is_closed_at_the_idle_time_and_the_cap_holds() {
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    config.idle_timeout = Duration::from_millis(600);
    config.max_connections = 1;
    let (_fixture, handle) = started("server-idle", config);
    let address = handle.local_addr();
    // The first connection holds the one place and sends nothing.
    let mut idle = TcpStream::connect(address).await.expect("a connection");
    // A second client waits: it is not served while the place is taken, and it is served when the
    // idle connection is closed.
    let asked = std::time::Instant::now();
    let waiting = tokio::spawn(async move {
        let body = network().to_string();
        let request = format!(
            "POST /api/indexer/status HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(address).await.expect("a connection");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("a request");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.expect("an answer");
        answer
    });
    let mut buffer = [0_u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(5), idle.read(&mut buffer))
        .await
        .expect("the idle connection to be closed");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    let answer = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the second client to be served")
        .expect("a task");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    // It was served only once the place came free, which is the idle time of the first.
    assert!(
        asked.elapsed() >= Duration::from_millis(500),
        "served after {:?}",
        asked.elapsed()
    );
    handle.stop().await;
}

/// A request of the connection from `source`, an address of the loopback range of its own.
async fn get_from(
    source: &str,
    address: std::net::SocketAddr,
    path: &str,
    headers: &str,
) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
    socket
        .bind(format!("{source}:0").parse().expect("an address"))
        .expect("a source address");
    let mut stream = socket.connect(address).await.expect("a connection");
    let request = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n{headers}\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    stream
}

fn counted(streams: usize, connections: usize) -> ServerConfig {
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    // The loopback is not counted by default; the test clients are.
    config.clients.exempt = Vec::new();
    config.clients.streams = streams;
    config.clients.connections = connections;
    config
}

#[tokio::test]
async fn one_client_cannot_take_all_the_event_stream_places() {
    // J7-06: the server's places are many (64 by default), the client's share is one.
    let (_fixture, handle) = started("server-client-streams", counted(1, 100));
    let address = handle.local_addr();
    let mut first = get_from("127.0.0.2", address, "/api/events", "").await;
    read_until(&mut first, "\r\n\r\n", 5).await;
    // The same client asks for a second stream: refused, with places left over.
    let mut second = get_from("127.0.0.2", address, "/api/events", "Connection: close\r\n").await;
    let answer = read_until(&mut second, "\r\n\r\n", 5).await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    // Another client has its own place.
    let mut other = get_from("127.0.0.3", address, "/api/events", "").await;
    let head = read_until(&mut other, "\r\n\r\n", 5).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    handle.stop().await;
}

#[tokio::test]
async fn one_client_cannot_hold_all_the_connections() {
    let (_fixture, handle) = started("server-client-connections", counted(8, 2));
    let address = handle.local_addr();
    let _held: Vec<TcpStream> = {
        let mut held = Vec::new();
        for _ in 0..2 {
            held.push(TcpStream::connect(address).await.expect("a connection"));
        }
        held
    };
    // Bind the source explicitly: a client of the same address.
    let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
    socket
        .bind("127.0.0.1:0".parse().expect("an address"))
        .expect("a source address");
    let mut third = socket.connect(address).await.expect("a connection");
    let mut buffer = [0_u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buffer))
        .await
        .expect("the third connection to be closed");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    // Another client is served.
    let mut other = get_from("127.0.0.2", address, "/api/events", "").await;
    let head = read_until(&mut other, "\r\n\r\n", 5).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    handle.stop().await;
}
