//! A banned address is refused at accept time, before any ML-DSA work: a client from it gets a
//! closed connection, and the process's count of accepted signatures does not move, nor does the
//! count of signatures the server made. It is alone in its file so that no other handshake of the
//! process moves the count.

#![cfg(all(feature = "node", feature = "difftest"))]

mod server_support;

use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::server::wire::Wire;
use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile, connect};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use server_support::*;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

#[tokio::test(start_paused = true)]
async fn a_banned_address_is_refused_before_any_signature_is_made_or_checked() {
    mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    let (server_id, client_id) = (identity(1), identity(2));
    let server = TlsProfile::server(&server_id, Arc::new(AnyNode)).expect("server");
    let bench = Bench::with_wire(options(), Wire::without_hello(Arc::new(server))).await;
    let client =
        Arc::new(TlsProfile::client_pinned(&client_id, server_id.node_id()).expect("client"));
    let (banned, honest) = (peer(2), peer(3));
    bench.server.ban(banned, "test");
    assert_eq!(bench.server.ban_reason(banned).as_deref(), Some("test"));
    let before = tls::signatures_verified();

    // Ten attempts from the banned address, each with a real client hello: every one is closed.
    for _ in 0..10 {
        let (near, far) = tokio::io::duplex(64 * 1024);
        bench.server.accept(Box::new(far), banned);
        let refused = connect(Arc::clone(&client), near, LIMIT).await;
        assert!(refused.is_err());
    }
    assert_eq!(
        server_id.signatures_made(),
        0,
        "the server made no signature"
    );
    assert_eq!(client_id.signatures_made(), 0, "the client made none");
    assert_eq!(
        tls::signatures_verified(),
        before,
        "no signature was verified"
    );
    assert!(bench.fakes.events.events().is_empty());

    // The control: the same client from an address that is not banned completes a handshake,
    // which moves each of the counts, so the counts above could have moved.
    let (near, far) = tokio::io::duplex(64 * 1024);
    bench.server.accept(Box::new(far), honest);
    connect(Arc::clone(&client), near, LIMIT)
        .await
        .expect("an address that is not banned connects");
    // The client is done before the server has read its Finished; let the server's task run.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server_id.signatures_made(), 1);
    assert_eq!(client_id.signatures_made(), 1);
    assert_eq!(tls::signatures_verified() - before, 2);

    // The ban ends with its time (10 s in the tests' options).
    bench.fakes.clock.advance(10_000);
    let (near, far) = tokio::io::duplex(64 * 1024);
    bench.server.accept(Box::new(far), banned);
    connect(client, near, LIMIT)
        .await
        .expect("the address connects once its ban has ended");
}
