//! A small peer for the gates of the TLS transport: a listener and a dialler that run the node's
//! TLS profile over plain TCP, and a handshake benchmark.
//!
//! ```text
//! wire_probe id CONFIG_DIR                    the node id of the node key in CONFIG_DIR
//! wire_probe id-of-spki FILE                  the node id of the DER SubjectPublicKeyInfo in FILE
//! wire_probe serve ADDR CONFIG_DIR [COUNT]    handle COUNT connections one after the other
//!                                             (default 1; a refused one counts), say hello
//! wire_probe dial ADDR CONFIG_DIR [PIN_HEX]   connect once, optionally pinned to a node id
//! wire_probe bench [N]                        N handshakes over loopback, with the bytes sent
//! wire_probe prims [N]                        the handshake signature, signed and verified N times
//! ```
//!
//! `CONFIG_DIR` holds a `node-key.json` (`heartwood config node-key` writes one). The listener
//! accepts any well-formed ML-DSA-65 key; the dialler is unpinned unless it is given a node id.
//! Nothing here builds a message of its own: every byte on the wire is what the profile and the
//! TLS library send. The example is for interop and measurement runs, not for a node.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use heartwood_p2p::tls::{
    AnyNode, MlDsa65Tls, NodeId, NodeIdentity, Role, SPKI_PREFIX, TlsProfile, TlsSigningKey,
    accept, connect, public_key_of_spki, spki_of,
};
use rustls::SignatureScheme;
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::sign::SigningKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

const LIMIT: Duration = Duration::from_secs(10);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(message) = run(&args) {
        eprintln!("wire_probe: {message}");
        std::process::exit(1);
    }
}

fn run(args: &[&str]) -> Result<(), String> {
    heartwood_primitives::mldsa::selftest::run()
        .map_err(|error| format!("self-test: {error:?}"))?;
    match args {
        ["id", dir] => {
            println!("{}", load(dir)?.node_id());
            Ok(())
        }
        ["id-of-spki", file] => {
            let der = std::fs::read(file).map_err(|error| format!("{file}: {error}"))?;
            let key = public_key_of_spki(&der).map_err(|error| error.to_string())?;
            println!("{}", NodeId::of(&key));
            Ok(())
        }
        ["serve", address, dir] => runtime()?.block_on(serve(address, dir, 1)),
        ["serve", address, dir, count] => {
            let count = count.parse().map_err(|_| "COUNT is not a number")?;
            runtime()?.block_on(serve(address, dir, count))
        }
        ["dial", address, dir] => runtime()?.block_on(dial(address, dir, None)),
        ["dial", address, dir, pin] => {
            let pin = NodeId::from_hex(pin).ok_or("PIN_HEX is not a node id")?;
            runtime()?.block_on(dial(address, dir, Some(pin)))
        }
        ["prims"] => prims(1000),
        ["prims", n] => prims(n.parse().map_err(|_| "N is not a number")?),
        ["bench"] => bench(1000),
        ["bench", n] => bench(n.parse().map_err(|_| "N is not a number")?),
        _ => Err("see the usage in the file's documentation".to_owned()),
    }
}

/// One thread's runtime: a side of a connection runs on one thread.
fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())
}

fn load(dir: &str) -> Result<NodeIdentity, String> {
    NodeIdentity::load(Path::new(dir)).map_err(|error| error.to_string())
}

fn address(text: &str) -> Result<SocketAddr, String> {
    text.parse()
        .map_err(|_| format!("{text} is not an address and a port"))
}

async fn serve(address_text: &str, dir: &str, count: usize) -> Result<(), String> {
    let identity = load(dir)?;
    let config = Arc::new(
        TlsProfile::server(&identity, Arc::new(AnyNode)).map_err(|error| error.to_string())?,
    );
    let listener = TcpListener::bind(address(address_text)?)
        .await
        .map_err(|error| error.to_string())?;
    println!("serving on {address_text}, node id {}", identity.node_id());
    for _ in 0..count {
        let (stream, from) = listener.accept().await.map_err(|error| error.to_string())?;
        match accept(config.clone(), stream, LIMIT).await {
            Ok((mut stream, peer)) => {
                let (_, connection) = stream.get_ref();
                let group = connection.negotiated_key_exchange_group().map(|g| g.name());
                println!("{from}: accepted, peer node id {peer}, group {group:?}");
                let _ = stream.write_all(b"hello from heartwood\n").await;
                let _ = stream.flush().await;
                let mut sink = [0u8; 256];
                let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut sink)).await;
            }
            Err(error) => println!("{from}: refused: {error}"),
        }
    }
    Ok(())
}

async fn dial(address_text: &str, dir: &str, pin: Option<NodeId>) -> Result<(), String> {
    let identity = load(dir)?;
    let config = match pin {
        Some(id) => TlsProfile::client_pinned(&identity, id),
        None => TlsProfile::client_unpinned(&identity),
    };
    let config = Arc::new(config.map_err(|error| error.to_string())?);
    let stream = TcpStream::connect(address(address_text)?)
        .await
        .map_err(|error| error.to_string())?;
    let (mut stream, peer) = connect(config, stream, LIMIT)
        .await
        .map_err(|error| error.to_string())?;
    let group = stream.get_ref().1.negotiated_key_exchange_group();
    println!(
        "connected to {address_text}: peer node id {peer}, group {:?}",
        group.map(|g| g.name())
    );
    let mut reply = Vec::new();
    let mut chunk = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    reply.extend_from_slice(&chunk[..n]);
                    if reply.contains(&b'\n') {
                        break;
                    }
                }
            }
        }
    })
    .await;
    println!(
        "reply: {:?}{}",
        String::from_utf8_lossy(&reply).trim_end(),
        if read.is_err() { " (timed out)" } else { "" }
    );
    let _ = stream.shutdown().await;
    Ok(())
}

/// A stream that counts the bytes that pass through it, both ways.
struct Counting {
    inner: TcpStream,
    read: Arc<AtomicU64>,
    written: Arc<AtomicU64>,
}

impl AsyncRead for Counting {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            self.read
                .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        }
        poll
    }
}

impl AsyncWrite for Counting {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &poll {
            self.written.fetch_add(*n as u64, Ordering::Relaxed);
        }
        poll
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The time from opening the connection to the first application byte of the server, handshake
/// included: sequential, one thread for each side (pin the process to two cores with `taskset`
/// for a steady figure), loopback TCP with TCP_NODELAY, 50 warm-up handshakes. The bytes are
/// those of the handshake, counted at the client: what it wrote, and what it read before the
/// handshake returned (the server sends no session tickets, and sends its first application byte
/// only after it has read the client's last flight).
fn bench(n: usize) -> Result<(), String> {
    if n == 0 {
        return Err("N must be at least 1".to_owned());
    }
    let warm = 50;
    let total = n + warm;
    let server_identity = NodeIdentity::new(Arc::new(seed(1)));
    let client_identity = NodeIdentity::new(Arc::new(seed(2)));
    let server_config = Arc::new(
        TlsProfile::server(&server_identity, Arc::new(AnyNode)).map_err(|e| e.to_string())?,
    );
    let client_config =
        Arc::new(TlsProfile::client_unpinned(&client_identity).map_err(|e| e.to_string())?);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let target = listener.local_addr().map_err(|e| e.to_string())?;
    let server = std::thread::spawn(move || -> Result<usize, String> {
        runtime()?.block_on(async move {
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let listener = TcpListener::from_std(listener).map_err(|e| e.to_string())?;
            let mut failures = 0;
            for _ in 0..total {
                let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
                stream.set_nodelay(true).map_err(|e| e.to_string())?;
                match accept(server_config.clone(), stream, LIMIT).await {
                    Ok((mut stream, _)) => {
                        let _ = stream.write_all(b"k").await;
                        let _ = stream.flush().await;
                        let mut sink = [0u8; 64];
                        let _ = stream.read(&mut sink).await;
                    }
                    Err(_) => failures += 1,
                }
            }
            Ok(failures)
        })
    });
    let (times, sent, received) = runtime()?.block_on(async move {
        let mut times = Vec::with_capacity(n);
        let (mut sent, mut received) = (0, 0);
        for i in 0..total {
            let started = Instant::now();
            let tcp = TcpStream::connect(target)
                .await
                .map_err(|e| e.to_string())?;
            tcp.set_nodelay(true).map_err(|e| e.to_string())?;
            let (read, written) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
            let counted = Counting {
                inner: tcp,
                read: read.clone(),
                written: written.clone(),
            };
            let (mut stream, _) = connect(client_config.clone(), counted, LIMIT)
                .await
                .map_err(|e| e.to_string())?;
            let handshake = (
                written.load(Ordering::Relaxed),
                read.load(Ordering::Relaxed),
            );
            let mut first = [0u8; 1];
            stream
                .read_exact(&mut first)
                .await
                .map_err(|e| e.to_string())?;
            let took = started.elapsed();
            if first != *b"k" {
                return Err("the server's first byte is not the expected one".to_owned());
            }
            if i >= warm {
                times.push(took);
                (sent, received) = handshake;
            }
        }
        Ok::<_, String>((times, sent, received))
    })?;
    let failures = server.join().map_err(|_| "the server thread panicked")??;
    let mut us: Vec<f64> = times.iter().map(|d| d.as_secs_f64() * 1e6).collect();
    us.sort_by(|a, b| a.total_cmp(b));
    let q = |p: f64| us[((us.len() as f64 - 1.0) * p).round() as usize];
    let mean = us.iter().sum::<f64>() / us.len() as f64;
    println!(
        "n = {n} handshakes (plus {warm} warm-up), sequential, one thread each side, loopback TCP with TCP_NODELAY"
    );
    println!(
        "tcp  X25519MLKEM768 + ML-DSA-65  RawKey  median {:>7.1} us  p10 {:>7.1}  p90 {:>7.1}  mean {:>7.1}  (server-side failures {failures})",
        q(0.5),
        q(0.1),
        q(0.9),
        mean
    );
    println!(
        "handshake bytes: C>S {sent} S>C {received} total {}",
        sent + received
    );
    Ok(())
}

fn seed(n: u8) -> heartwood_primitives::mldsa::MlDsaSeed {
    heartwood_primitives::mldsa::MlDsaSeed::from_bytes(zeroize::Zeroizing::new([n; 32]))
}

/// The time of the handshake signature alone: one server CertificateVerify input signed with the
/// node's signer, and verified with the provider's verification algorithm.
fn prims(n: usize) -> Result<(), String> {
    if n == 0 {
        return Err("N must be at least 1".to_owned());
    }
    let source = Arc::new(seed(1));
    let key = TlsSigningKey::new(source, Role::Server);
    let signer = key
        .choose_scheme(&[SignatureScheme::ML_DSA_65])
        .ok_or("no signer")?;
    let mut message = vec![0x20u8; 64];
    message.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    message.push(0);
    message.extend_from_slice(&[7u8; 48]);
    let spki = spki_of(key.public_key());
    let public = &spki[SPKI_PREFIX.len()..];
    let algorithm = MlDsa65Tls::for_peer(Role::Server);
    let mut signature = Vec::new();
    let (mut sign, mut verify) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for i in 0..n + 20 {
        let started = Instant::now();
        signature = signer.sign(&message).map_err(|e| e.to_string())?;
        let signed = started.elapsed();
        let started = Instant::now();
        algorithm
            .verify_signature(public, &message, &signature)
            .map_err(|_| "the signature does not verify")?;
        let verified = started.elapsed();
        if i >= 20 {
            sign.push(signed);
            verify.push(verified);
        }
    }
    let median = |mut v: Vec<Duration>| {
        v.sort();
        v[v.len() / 2].as_secs_f64() * 1e6
    };
    println!(
        "handshake signature ({} bytes): sign median {:.1} us, verify median {:.1} us (n = {n})",
        signature.len(),
        median(sign),
        median(verify)
    );
    Ok(())
}
