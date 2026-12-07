//! Our client against stock servers that cannot speak the profile: OpenSSL's own `s_server`
//! limited to TLS 1.2, and one limited to classical groups. The client must end the handshake
//! without signing anything. (The listener's side of the same two rows is in `tls.rs`, with the
//! stock `s_client`.)
//!
//! The server is the stock program, started as a child process and killed through its handle.
//! Nothing is crafted: the stock program's own behaviour is the input. The tests skip with a
//! message when the program is not installed. The rows that need OpenSSL 3.5 (the hybrid group and
//! ML-DSA on the other side) are the container runs of the gate.

#![cfg(feature = "node")]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::tls::{self, NodeIdentity, TlsError, TlsProfile};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(10);

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

/// A directory of this test binary's own under the build's temporary directory.
fn directory(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stock-{name}"));
    std::fs::create_dir_all(&path).expect("a directory");
    path
}

/// A self-signed key and certificate for the stock server, made by the stock program; `None` when
/// the program is not installed.
fn certificate(directory: &Path) -> Option<(PathBuf, PathBuf)> {
    let (key, cert) = (directory.join("key.pem"), directory.join("cert.pem"));
    let made = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
        ])
        .args(["-nodes", "-days", "1", "-subj", "/CN=stock"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    made.success().then_some((key, cert))
}

/// The stock server child, killed and reaped when dropped.
struct StockServer(Child);

impl Drop for StockServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start `openssl s_server` with `arguments` on a free loopback port and wait until it accepts.
async fn stock_server(
    name: &str,
    arguments: &[&str],
) -> Option<(StockServer, std::net::SocketAddr)> {
    let directory = directory(name);
    let (key, cert) = certificate(&directory)?;
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        probe.local_addr().ok()?.port()
    };
    let child = Command::new("openssl")
        .arg("s_server")
        .arg("-accept")
        .arg(format!("127.0.0.1:{port}"))
        .arg("-key")
        .arg(&key)
        .arg("-cert")
        .arg(&cert)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let server = StockServer(child);
    let address: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    for _ in 0..100 {
        if TcpStream::connect(address).await.is_ok() {
            return Some((server, address));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// Dial `address` as a client pinned to some node and return what the handshake made of it, and
/// how many signatures the client made.
async fn dial(address: std::net::SocketAddr) -> (Result<(), TlsError>, u64) {
    start();
    let client = identity(1);
    let config =
        Arc::new(TlsProfile::client_pinned(&client, identity(2).node_id()).expect("a client"));
    let stream = TcpStream::connect(address).await.expect("connect");
    let outcome = tls::connect(config, stream, LIMIT).await.map(|_| ());
    (outcome, client.signatures_made())
}

#[tokio::test]
async fn a_stock_server_limited_to_tls_1_2_is_refused_by_our_client_before_it_signs() {
    let Some((_server, address)) = stock_server("tls12", &["-tls1_2"]).await else {
        eprintln!("openssl is not installed or did not start: skipped");
        return;
    };
    let (outcome, signed) = dial(address).await;
    assert!(
        matches!(outcome, Err(TlsError::Handshake(_))),
        "{outcome:?}"
    );
    assert_eq!(signed, 0);
}

#[tokio::test]
async fn a_stock_server_limited_to_classical_groups_is_refused_by_our_client_before_it_signs() {
    let arguments = ["-tls1_3", "-groups", "X25519:P-256"];
    let Some((_server, address)) = stock_server("classical", &arguments).await else {
        eprintln!("openssl is not installed or did not start: skipped");
        return;
    };
    let (outcome, signed) = dial(address).await;
    assert!(
        matches!(outcome, Err(TlsError::Handshake(_))),
        "{outcome:?}"
    );
    assert_eq!(signed, 0);
}
