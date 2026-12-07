//! What our client says first. The first flight of a dial is read back from the bytes the client
//! writes (the client's own output, not a crafted message) and its ClientHello is decoded: which
//! extensions it carries and what each one offers. The profile's properties that show there are
//! that it offers TLS 1.3 only, the one hybrid group with one key share, the one signature scheme
//! and the one suite, raw public keys in both directions, and none of: a server name, a session
//! ticket or pre-shared key, early data, post-handshake client authentication.

#![cfg(feature = "node")]

use std::sync::Arc;
use std::time::Duration;

use heartwood_p2p::tls::{self, NodeIdentity, TlsProfile};
use heartwood_primitives::mldsa::{self, MlDsaSeed};
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

const SERVER_NAME: u16 = 0;
const SUPPORTED_GROUPS: u16 = 10;
const SIGNATURE_ALGORITHMS: u16 = 13;
const CLIENT_CERTIFICATE_TYPE: u16 = 19;
const SERVER_CERTIFICATE_TYPE: u16 = 20;
const SESSION_TICKET: u16 = 35;
const PRE_SHARED_KEY: u16 = 41;
const EARLY_DATA: u16 = 42;
const SUPPORTED_VERSIONS: u16 = 43;
const POST_HANDSHAKE_AUTH: u16 = 49;
const KEY_SHARE: u16 = 51;

const X25519_MLKEM768: u16 = 0x11ec;
const ML_DSA_65: u16 = 0x0905;
const TLS13: u16 = 0x0304;
const TLS13_AES_256_GCM_SHA384: u16 = 0x1302;
const RAW_PUBLIC_KEY: u8 = 2;

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::new(Arc::new(MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))))
}

/// A cursor over a byte string that refuses to read past its end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> &'a [u8] {
        assert!(self.0.len() >= count, "a field runs past its end");
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        head
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.take(2).try_into().unwrap())
    }
    fn u24(&mut self) -> usize {
        let bytes = self.take(3);
        usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2])
    }
    fn vector8(&mut self) -> &'a [u8] {
        let length = usize::from(self.u8());
        self.take(length)
    }
    fn vector16(&mut self) -> &'a [u8] {
        let length = usize::from(self.u16());
        self.take(length)
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The ClientHello our client writes first, as the fields the profile cares about.
struct Hello {
    legacy_version: u16,
    session_id: usize,
    suites: Vec<u16>,
    compression: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    fn extension(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, body)| body.as_slice())
    }

    fn kinds(&self) -> Vec<u16> {
        self.extensions.iter().map(|(kind, _)| *kind).collect()
    }
}

fn pairs(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks(2)
        .map(|pair| u16::from_be_bytes(pair.try_into().unwrap()))
        .collect()
}

/// Decode the first record: a handshake record holding exactly one ClientHello.
fn decode(flight: &[u8]) -> Hello {
    let mut record = Reader(flight);
    assert_eq!(record.u8(), 22, "a handshake record");
    assert_eq!(record.u16() >> 8, 3, "a TLS record version");
    let body = record.vector16();
    let mut handshake = Reader(body);
    assert_eq!(handshake.u8(), 1, "a ClientHello");
    let length = handshake.u24();
    let mut hello = Reader(handshake.take(length));
    assert!(
        handshake.is_empty(),
        "the record holds one message and nothing else"
    );
    let legacy_version = hello.u16();
    let _random = hello.take(32);
    let session_id = hello.vector8().len();
    let suites = pairs(hello.vector16());
    let compression = hello.vector8().to_vec();
    let mut block = Reader(hello.vector16());
    assert!(hello.is_empty(), "extensions end the message");
    let mut extensions = Vec::new();
    while !block.is_empty() {
        let kind = block.u16();
        extensions.push((kind, block.vector16().to_vec()));
    }
    Hello {
        legacy_version,
        session_id,
        suites,
        compression,
        extensions,
    }
}

/// Dial with `client` and return the bytes it wrote first: the whole of the first record.
async fn first_flight(client: Arc<rustls::ClientConfig>) -> Vec<u8> {
    let (near, mut far) = tokio::io::duplex(64 * 1024);
    let dialling = tokio::spawn(async move {
        // The dial cannot finish: nobody answers. It ends when the far end is dropped.
        let _ = tls::connect(client, near, Duration::from_secs(10)).await;
    });
    let mut header = [0_u8; 5];
    far.read_exact(&mut header).await.expect("a record header");
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut flight = header.to_vec();
    flight.resize(5 + length, 0);
    far.read_exact(&mut flight[5..])
        .await
        .expect("a record body");
    drop(far);
    let _ = dialling.await;
    flight
}

async fn hello_of(client: Arc<rustls::ClientConfig>) -> Hello {
    decode(&first_flight(client).await)
}

/// No configuration is built before the self-test has passed in the process.
fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        mldsa::selftest::run().expect("the ML-DSA-65 self-test passes");
    });
}

fn pinned() -> Arc<rustls::ClientConfig> {
    start();
    Arc::new(TlsProfile::client_pinned(&identity(1), identity(2).node_id()).expect("a client"))
}

fn unpinned() -> Arc<rustls::ClientConfig> {
    start();
    Arc::new(TlsProfile::client_unpinned(&identity(1)).expect("a client"))
}

#[tokio::test]
async fn the_client_hello_offers_tls_13_and_the_one_suite_and_nothing_older() {
    for config in [pinned(), unpinned()] {
        let hello = hello_of(config).await;
        assert_eq!(hello.legacy_version, 0x0303);
        assert_eq!(hello.suites, vec![TLS13_AES_256_GCM_SHA384]);
        assert_eq!(hello.compression, vec![0]);
        let versions = hello
            .extension(SUPPORTED_VERSIONS)
            .expect("supported_versions");
        // A one-byte list length, then the versions.
        assert_eq!(versions[0], 2);
        assert_eq!(pairs(&versions[1..]), vec![TLS13]);
    }
}

#[tokio::test]
async fn the_client_hello_offers_the_one_hybrid_group_with_one_key_share_and_the_one_scheme() {
    let hello = hello_of(pinned()).await;
    let groups = hello.extension(SUPPORTED_GROUPS).expect("supported_groups");
    assert_eq!(pairs(&groups[2..]), vec![X25519_MLKEM768]);
    assert_eq!(
        usize::from(u16::from_be_bytes([groups[0], groups[1]])),
        groups.len() - 2
    );

    // One key share, of the hybrid group, 1,184 bytes of ML-KEM-768 encapsulation key and 32 of
    // X25519.
    let share = hello.extension(KEY_SHARE).expect("key_share");
    let mut entries = Reader(share);
    let mut list = Reader(entries.vector16());
    assert!(entries.is_empty());
    assert_eq!(list.u16(), X25519_MLKEM768);
    assert_eq!(list.vector16().len(), 1184 + 32);
    assert!(list.is_empty(), "exactly one key share");

    let schemes = hello
        .extension(SIGNATURE_ALGORITHMS)
        .expect("signature_algorithms");
    assert_eq!(pairs(&schemes[2..]), vec![ML_DSA_65]);
}

#[tokio::test]
async fn the_client_hello_asks_for_raw_public_keys_in_both_directions() {
    let hello = hello_of(pinned()).await;
    for kind in [CLIENT_CERTIFICATE_TYPE, SERVER_CERTIFICATE_TYPE] {
        let body = hello.extension(kind).expect("a certificate type extension");
        assert_eq!(body, [1, RAW_PUBLIC_KEY], "extension {kind}");
    }
}

#[tokio::test]
async fn the_client_hello_carries_no_server_name_no_ticket_no_early_data_and_no_post_handshake_authentication()
 {
    for config in [pinned(), unpinned()] {
        let hello = hello_of(config).await;
        let kinds = hello.kinds();
        for (kind, what) in [
            (SERVER_NAME, "server_name"),
            (SESSION_TICKET, "session_ticket"),
            (PRE_SHARED_KEY, "pre_shared_key"),
            (EARLY_DATA, "early_data"),
            (POST_HANDSHAKE_AUTH, "post_handshake_auth"),
        ] {
            assert!(
                !kinds.contains(&kind),
                "the hello carries {what}: {kinds:?}"
            );
        }
        assert_eq!(
            hello.session_id, 32,
            "TLS 1.3 compatibility mode: the legacy session id"
        );
    }
}

/// The whole list, so that a library update that adds an extension is seen and reviewed (the
/// pin of the library makes every change a reviewed commit). The four that no property above
/// names are the library's own: status_request (5), ec_point_formats (11),
/// extended_master_secret (23) and psk_key_exchange_modes (45); none of them offers anything the
/// profile refuses (no pre_shared_key goes with the modes, and the server issues no ticket).
#[tokio::test]
async fn the_extensions_of_the_client_hello_are_the_profiles_and_no_others() {
    for config in [pinned(), unpinned()] {
        let mut kinds = hello_of(config).await.kinds();
        kinds.sort_unstable();
        assert_eq!(kinds, vec![5, 10, 11, 13, 19, 20, 23, 43, 45, 51]);
    }
}
