//! A handshake between two of our nodes has each side verify the other's signature: the count of
//! accepted signatures moves by two. This is the test a verifier that skips the check cannot pass
//! (the tests that tamper with a signature are run separately by a person). It is alone in its file so
//! that no other handshake of the process moves the count.

use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::tls::{self, AnyNode, NodeIdentity, TlsProfile, accept, connect};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

#[tokio::test]
async fn each_side_of_a_handshake_verifies_the_other_sides_signature() {
    mldsa::selftest::run().expect("the self-test passes");
    let (a, b) = (identity(1), identity(2));
    let server = Arc::new(TlsProfile::server(&a, Arc::new(AnyNode)).expect("server"));
    let client = Arc::new(TlsProfile::client_pinned(&b, a.node_id()).expect("client"));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let limit = Duration::from_secs(10);
    let before = tls::signatures_verified();
    mldsa::reset_sampling();
    let serving = async move {
        let (stream, _) = listener.accept().await.expect("accept");
        accept(server, stream, limit).await.map(|(_, id)| id)
    };
    let dialling = async move {
        let stream = TcpStream::connect(address).await.expect("connect");
        connect(client, stream, limit).await.map(|(_, id)| id)
    };
    let (served, dialled) = tokio::join!(serving, dialling);
    assert_eq!(served, Ok(b.node_id()));
    assert_eq!(dialled, Ok(a.node_id()));
    assert_eq!(tls::signatures_verified() - before, 2);
    // The two handshake signatures took no part in the sampling of transactions.
    assert_eq!(mldsa::accepted_transactions(), 0);
}
