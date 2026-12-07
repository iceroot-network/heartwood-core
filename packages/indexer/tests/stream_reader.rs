//! The event streams of one server share one connection to the index: a stream costs no
//! connection of its own, so the number of streams the operator allows is not a number of open
//! index files. This file holds one test, so the open files it counts are its own.

mod support;

use std::sync::Arc;
use std::time::Duration;

use heartwood_indexer::server::{ServerConfig, start};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// How many open files of this process are the index file or its log files.
fn index_files(path: &std::path::Path) -> usize {
    let name = path.to_string_lossy().into_owned();
    std::fs::read_dir("/proc/self/fd")
        .expect("the open files")
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .filter(|target| target.to_string_lossy().starts_with(&name))
        .count()
}

async fn open_stream(address: std::net::SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let request = format!("GET /api/events HTTP/1.1\r\nHost: {address}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("a request");
    let mut head = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
            .await
            .expect("the head of the stream")
            .expect("a read");
        assert!(read > 0, "the stream was closed");
        head.extend_from_slice(&buffer[..read]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_open_streams_share_one_index_reader() {
    let mut fixture = Fixture::new("stream-reader");
    let producer = actor();
    fixture.push(&BlockSpec::new(1, *producer.address.as_bytes(), Vec::new()));
    let mut config = ServerConfig::new(([127, 0, 0, 1], 0).into());
    config.max_streams = 64;
    let handle = start(
        Arc::new(fixture.serving_context()),
        config,
        &tokio::runtime::Handle::current(),
    )
    .expect("a server");
    let address = handle.local_addr();
    let mut streams = vec![open_stream(address).await];
    let with_one = index_files(&fixture.path);
    for _ in 0..24 {
        streams.push(open_stream(address).await);
    }
    let with_many = index_files(&fixture.path);
    assert_eq!(
        with_one, with_many,
        "25 streams hold {with_many} index files, one holds {with_one}"
    );
    // A block saved while they are open reaches every one of them.
    fixture.push(&BlockSpec::new(2, *producer.address.as_bytes(), Vec::new()));
    for stream in &mut streams {
        let mut text = String::new();
        let mut buffer = [0_u8; 2048];
        while !text.contains("block.applied") {
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                .await
                .expect("the event")
                .expect("a read");
            assert!(read > 0, "the stream was closed");
            text.push_str(&String::from_utf8_lossy(&buffer[..read]));
        }
    }
    drop(streams);
    handle.stop().await;
}
