//! A large message over the TLS profile arrives whole with nothing written after it. The TLS
//! stream keeps the bytes a full socket did not take and sends them with its next write or flush,
//! so a writer that only writes leaves the end of its last message in the sender until it writes
//! something else (the server's ping, every 15 s). Each side's writer sends one message through a
//! pipe of 16 KiB to a reader that waits before it reads; the whole message must arrive within a
//! few seconds.

#![cfg(feature = "node")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::server::listener::{self, Frame, FrameReader, FrameWriter, Upgrade};
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile};
use heartwood_p2p::transport::{self, Reader, Received, Stream, Writer};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);
/// The room of the pipe between the two sides.
const PIPE: usize = 16 * 1024;
/// The size of a reply of the kind that was held: a status with its attestations.
const MESSAGE: usize = 178_442;
/// How long the reader waits before it reads, so that the writer fills the pipe.
const WAIT: Duration = Duration::from_millis(1500);
/// How long the reader then has for the whole message: well below the 15 s of the ping.
const BOUND: Duration = Duration::from_secs(3);

fn identity(n: u8) -> NodeIdentity {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// An open WebSocket under the TLS profile over an in-memory pipe of [`PIPE`] bytes: the server's
/// reader and writer, then the client's.
async fn open() -> (FrameReader, FrameWriter, Reader, Writer) {
    let (server, client) = (identity(1), identity(2));
    let server_config = Arc::new(TlsProfile::server(&server, Arc::new(AnyNode)).expect("server"));
    let client_config =
        Arc::new(TlsProfile::client_pinned(&client, server.node_id()).expect("client"));
    let (near, far) = tokio::io::duplex(PIPE);
    let address = SocketAddr::from(([127, 0, 0, 1], 27668));
    let serving = async move {
        let (stream, _) = tls::accept(server_config, far, LIMIT)
            .await
            .expect("accept");
        listener::upgrade(Box::new(stream) as Box<dyn Stream>).await
    };
    let dialling = async move {
        let (stream, _) = tls::connect(client_config, near, LIMIT)
            .await
            .expect("connect");
        transport::open(Box::new(stream) as Box<dyn Stream>, address).await
    };
    let (served, dialled) = tokio::join!(serving, dialling);
    let Upgrade::Open(frames, replies) = served else {
        panic!("the server did not open the WebSocket");
    };
    let (reader, writer) = dialled.expect("the client opens the WebSocket");
    (frames, replies, reader, writer)
}

fn message() -> Vec<u8> {
    (0..MESSAGE).map(|n| (n % 251) as u8).collect()
}

#[tokio::test]
async fn a_large_reply_reaches_the_client_whole_with_nothing_written_after_it() {
    let (_frames, replies, mut reader, _writer) = open().await;
    replies.binary(&message(), true);
    sleep(WAIT).await;
    let started = Instant::now();
    let received = timeout(BOUND, reader.next(2 * MESSAGE)).await;
    let took = started.elapsed();
    assert!(
        matches!(&received, Ok(Received::Binary(bytes)) if *bytes == message()),
        "the reply was not whole within {BOUND:?} ({took:?})"
    );
}

#[tokio::test]
async fn a_large_request_reaches_the_server_whole_with_nothing_written_after_it() {
    let (mut frames, _replies, _reader, writer) = open().await;
    writer.binary(message());
    sleep(WAIT).await;
    let started = Instant::now();
    let received = timeout(BOUND, frames.next()).await;
    let took = started.elapsed();
    assert!(
        matches!(&received, Ok(Frame::Binary(bytes)) if *bytes == message()),
        "the request was not whole within {BOUND:?} ({took:?})"
    );
}
