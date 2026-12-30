//! The guard of the indexer's connections over real loopback sockets: a request that drips in is
//! cut at the request time, a connection past its life is closed between two requests, and the
//! request bodies the server buffers at once stay within a budget with a share for each client.
//! Every request is well formed; the ones that stall are valid requests that stop early.

mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::serve::Listener;
use heartwood_indexer::edge::{ANSWER_GRACE, ANSWER_PACE, Edge, Limited};
use heartwood_indexer::server::{Peer, ServerConfig, router, start};
use serde_json::{Value, json};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

fn network() -> Value {
    json!({ "network_identifier": { "blockchain": "iceroot", "network": NETWORK } })
}

fn one_block(name: &str) -> Fixture {
    let mut fixture = Fixture::new(name);
    let producer = actor();
    fixture.push(&BlockSpec::new(1, *producer.address.as_bytes(), Vec::new()));
    fixture
}

/// A server on an edge with the given idle time, request time and longest life.
async fn serve_with(
    fixture: &Fixture,
    idle: Duration,
    request: Duration,
    life: Duration,
) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a listener");
    let address = listener.local_addr().expect("an address");
    let config = ServerConfig::new(address);
    let app = router(Arc::new(fixture.serving_context()), &config);
    let edge = Edge::new(listener, 16, idle).with_times(request, life);
    tokio::spawn(async move {
        let _ = axum::serve(edge, app.into_make_service_with_connect_info::<Peer>()).await;
    });
    address
}

fn status_request(address: SocketAddr) -> String {
    let body = network().to_string();
    format!(
        "POST /api/indexer/status HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Read one answer (head and body) from `stream`; none when the connection is closed first.
async fn answer(stream: &mut TcpStream) -> Option<String> {
    let mut text = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        if let Some(end) = text.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&text[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if text.len() >= end + 4 + length {
                return Some(String::from_utf8_lossy(&text).into_owned());
            }
        }
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => text.extend_from_slice(&buffer[..read]),
        }
    }
}

#[tokio::test]
async fn a_header_dripped_one_byte_at_a_time_is_cut_at_the_request_time() {
    let fixture = one_block("edge-drip");
    // The idle time is far above the pace of the drip, the request time is not.
    let address = serve_with(
        &fixture,
        Duration::from_millis(1_000),
        Duration::from_millis(400),
        Duration::from_secs(600),
    )
    .await;
    let request = status_request(address);
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let started = Instant::now();
    let (mut reader, mut writer) = stream.split();
    let drip = async {
        // A valid request, one byte every 100 ms, never finished inside the test.
        for byte in request.bytes() {
            if writer.write_all(&[byte]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let closed = async {
        let mut buffer = [0_u8; 64];
        loop {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    };
    let cut = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::select! { () = drip => {}, () = closed => {} }
    })
    .await;
    assert!(cut.is_ok(), "a request dripped in was never cut");
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(350), "{took:?}");
    assert!(took < Duration::from_millis(1_500), "{took:?}");
}

#[tokio::test]
async fn a_connection_past_its_life_is_closed_between_requests() {
    let fixture = one_block("edge-life");
    let address = serve_with(
        &fixture,
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_millis(600),
    )
    .await;
    let request = status_request(address);
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let started = Instant::now();
    let mut answered = 0_u32;
    // One cheap question every 100 ms: the connection is never idle for the idle time.
    let closed_at = loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if started.elapsed() > Duration::from_secs(3) {
            panic!("a connection kept past its life: {answered} answers");
        }
        if stream.write_all(request.as_bytes()).await.is_err() {
            break started.elapsed();
        }
        match answer(&mut stream).await {
            Some(text) => {
                assert!(text.starts_with("HTTP/1.1 200"), "{text}");
                answered += 1;
            }
            None => break started.elapsed(),
        }
    };
    assert!(answered >= 3, "{answered}");
    assert!(closed_at >= Duration::from_millis(550), "{closed_at:?}");
    // A new connection is served.
    let mut fresh = TcpStream::connect(address).await.expect("a connection");
    fresh
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    let text = answer(&mut fresh).await.expect("an answer");
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
}

/// A client at `source` (a loopback address) that has sent the head of a valid POST declaring the
/// largest body and `sent` bytes of it, and then stops.
async fn stalled_body(address: SocketAddr, source: &str, sent: usize) -> TcpStream {
    let socket = TcpSocket::new_v4().expect("a socket");
    socket
        .bind(format!("{source}:0").parse().expect("an address"))
        .expect("a source address");
    let mut stream = socket.connect(address).await.expect("a connection");
    let head = format!(
        "POST /api/indexer/status HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n\
         Content-Length: 4194304\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.expect("a head");
    // A valid JSON object is a prefix of what is sent: spaces inside an opened object.
    let mut body = vec![b' '; sent];
    body[0] = b'{';
    stream.write_all(&body).await.expect("a body");
    stream
}

#[tokio::test]
async fn bodies_buffered_at_once_stay_within_the_budget() {
    let fixture = one_block("edge-budget");
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    // The test clients are counted.
    config.clients.exempt = Vec::new();
    let handle = start(
        Arc::new(fixture.serving_context()),
        config,
        &tokio::runtime::Handle::current(),
    )
    .expect("a server");
    let address = handle.local_addr();
    // One client has two partially read bodies (3.5 MiB of the 4 MiB each).
    let sent = 3_670_016;
    let mut first = stalled_body(address, "127.0.0.2", sent).await;
    let mut second = stalled_body(address, "127.0.0.2", sent).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Fill the 8 MiB share exactly. Send only the first excess byte so the refusal
    // cannot close the connection while the test is still writing the rest of a large body.
    let remaining = 8 * 1024 * 1024 - 2 * sent;
    let mut third = stalled_body(address, "127.0.0.2", remaining).await;
    let waiting = tokio::time::timeout(Duration::from_millis(300), answer(&mut third)).await;
    assert!(waiting.is_err(), "a body at the share was refused");
    third
        .write_all(b" ")
        .await
        .expect("one byte over the share");
    let refused = tokio::time::timeout(Duration::from_secs(5), answer(&mut third))
        .await
        .expect("the body past the client's share of the budget to be refused");
    let text = refused.expect("an answer");
    assert!(text.starts_with("HTTP/1.1 503"), "{text}");
    // The two that fit are still being read, and another client is served.
    for stream in [&mut first, &mut second] {
        let waiting = tokio::time::timeout(Duration::from_millis(300), answer(stream)).await;
        assert!(waiting.is_err(), "a body within the share was refused");
    }
    let mut other = TcpStream::connect(address).await.expect("a connection");
    other
        .write_all(status_request(address).as_bytes())
        .await
        .expect("a request");
    let text = answer(&mut other).await.expect("an answer");
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    drop((first, second, third));
    handle.stop().await;
}

#[tokio::test]
async fn an_open_event_stream_is_neither_idle_nor_past_its_life() {
    let fixture = one_block("edge-stream");
    // The stream's keepalive comes every 15 s, far past the idle time and the life used here.
    let address = serve_with(
        &fixture,
        Duration::from_millis(500),
        Duration::from_secs(60),
        Duration::from_millis(400),
    )
    .await;
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let request = format!("GET /api/events HTTP/1.1\r\nHost: {address}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    let mut buffer = [0_u8; 4096];
    let head = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buffer))
        .await
        .expect("the head of the stream")
        .expect("a read");
    assert!(head > 0);
    assert!(String::from_utf8_lossy(&buffer[..head]).starts_with("HTTP/1.1 200"));
    // Past the idle time and the life: the stream is still open.
    let waiting = tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return false,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(waiting.is_err(), "the event stream was closed");
}

/// An edge with the given idle time over a loopback listener whose connections have a small send
/// buffer, and a client with a small receive buffer, so that a write waits soon for the client.
async fn small_buffers(idle: Duration) -> (Limited, TcpStream) {
    paced(idle, ANSWER_GRACE, ANSWER_PACE).await
}

/// The same with the grace and the pace of the answers.
async fn paced(idle: Duration, grace: Duration, pace: u32) -> (Limited, TcpStream) {
    let socket = TcpSocket::new_v4().expect("a socket");
    socket.set_send_buffer_size(4096).expect("a send buffer");
    socket
        .bind("127.0.0.1:0".parse().expect("an address"))
        .expect("a bind");
    let listener = socket.listen(8).expect("a listener");
    let address = listener.local_addr().expect("an address");
    let client = TcpSocket::new_v4().expect("a socket");
    client.set_recv_buffer_size(4096).expect("a receive buffer");
    let client = client.connect(address).await.expect("a connection");
    let mut edge = Edge::new(listener, 4, idle).with_pace(grace, pace);
    let (io, _) = Listener::accept(&mut edge).await;
    (io, client)
}

/// Write to `io` for `run` as an open event stream does (its busy mark held); the kind of the
/// error of the first write that fails, none when every write went through.
async fn stream_to(io: &mut Limited, run: Duration) -> Option<std::io::ErrorKind> {
    let _open = io.busy().enter();
    let chunk = [b'x'; 4096];
    let failed = tokio::time::timeout(run, async {
        loop {
            if let Err(error) = io.write_all(&chunk).await {
                return error.kind();
            }
        }
    });
    failed.await.ok()
}

#[tokio::test]
async fn an_open_event_stream_that_the_client_does_not_read_is_cut_after_the_idle_time() {
    let (mut io, _client) = small_buffers(Duration::from_millis(500)).await;
    let started = Instant::now();
    let failed = stream_to(&mut io, Duration::from_secs(4)).await;
    assert_eq!(failed, Some(std::io::ErrorKind::TimedOut));
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(450), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

#[tokio::test]
async fn an_open_event_stream_that_the_client_reads_slowly_stays_open() {
    // The client reads 2 KiB every 50 ms, far slower than the stream writes; each read frees room
    // well inside the idle time, so no write waits that long.
    let (mut io, mut client) = small_buffers(Duration::from_millis(1_000)).await;
    let run = Duration::from_secs(3);
    let reader = async {
        let mut buffer = [0_u8; 2048];
        let mut read = 0;
        let started = Instant::now();
        while started.elapsed() < run {
            match client.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(count) => read += count,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        read
    };
    let (failed, read) = tokio::join!(stream_to(&mut io, run), reader);
    assert_eq!(failed, None, "a client that reads was cut");
    assert!(read > 40 * 1024, "{read}");
}

/// Write an answer of `length` bytes to a client that reads `step` bytes every 20 ms, on an edge
/// with a grace of half a second and a pace of 40,000 bytes a second: what the write ends with, and
/// how long it took. No pause of the client is near the idle time.
async fn answer_to(length: usize, step: usize) -> (std::io::Result<()>, Duration) {
    let (mut io, mut client) =
        paced(Duration::from_secs(30), Duration::from_millis(500), 40_000).await;
    let started = Instant::now();
    let reader = async {
        let mut buffer = vec![0_u8; step];
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if matches!(client.read(&mut buffer).await, Ok(0) | Err(_)) {
                return;
            }
        }
    };
    let answer = vec![b'x'; length];
    let written = tokio::select! {
        written = io.write_all(&answer) => written,
        () = reader => panic!("the client saw an end"),
    };
    (written, started.elapsed())
}

#[tokio::test]
async fn a_client_that_takes_a_large_answer_too_slowly_is_cut_although_it_reads() {
    // 12,800 bytes a second at most, a third of the pace: the answer would take over 80 seconds.
    let (written, took) = answer_to(1024 * 1024, 256).await;
    let kind = written.expect_err("a slow reader held the answer").kind();
    assert_eq!(kind, std::io::ErrorKind::TimedOut);
    assert!(took >= Duration::from_millis(450), "{took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
}

#[tokio::test]
async fn a_slow_line_that_keeps_the_pace_gets_the_whole_of_a_large_answer() {
    // About 200,000 bytes a second, or less where the machine is busy, for several times the grace.
    let (written, took) = answer_to(400 * 1024, 4096).await;
    assert!(written.is_ok(), "{written:?} after {took:?}");
    assert!(took >= Duration::from_millis(1_000), "{took:?}");
}

#[tokio::test]
async fn answers_on_one_connection_are_judged_each_from_its_own_start() {
    // A pause between two requests, longer than the grace, is not the time of an answer.
    let (mut io, mut client) =
        paced(Duration::from_secs(30), Duration::from_millis(200), 40_000).await;
    for _ in 0..3 {
        drop(io.busy().enter());
        io.write_all(&[b'x'; 1024]).await.expect("a small answer");
        let mut buffer = [0_u8; 1024];
        client.read_exact(&mut buffer).await.expect("the answer");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // The defaults: a phone on a line of 64 kbit/s has twice the pace.
    assert_eq!((ANSWER_GRACE.as_secs(), ANSWER_PACE), (60, 4_096));
}
