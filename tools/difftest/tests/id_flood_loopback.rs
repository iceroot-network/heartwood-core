//! The flood arm of S-ID-L17 and the honest clients of a live run, against the real HTTP edge of
//! the node API on loopback.
//!
//! The edge limits a client by its remote address (`docs/spec/api.md`, section 8; the key is the
//! IPv4 address, or the /64 prefix of an IPv6 one), 300 requests in a window of 60 seconds by
//! default. A client that connects without choosing its source address to a loopback address is
//! seen by the node as 127.0.0.1, whichever node it asks; so the transaction generator and the
//! run's own reads share one count, and a flood that did the same would use it up. The flood sends
//! from source addresses of its own (`live_id::flood_source`), so the node limits the flood and
//! not the run; and a read or a generator call that is limited anyway waits what the 429 names, once,
//! and asks again.
//!
//! The real API server over a stored chain is started on a loopback socket with the node's own
//! default rate limit. The flood runs with the arm's rate (32 clients at 4 requests a second);
//! the run's read path (`live_id::api`) and the generator's (`heartwood_txgen::api`) then ask the
//! same node. No devnet, no node process and no second host is involved.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use heartwood_api::server::{self, ServerHandle};
use heartwood_api::{ApiContext, RateLimitConfig};
use heartwood_difftest::id_vectors;
use heartwood_difftest::live_id::api::{self, Http, Reply};
use heartwood_difftest::live_id::checks::RoundSnapshot;
use heartwood_difftest::live_id::driver::{Clock, SystemClock};
use heartwood_difftest::live_id::flood::{Answer, FloodPlan, Job, Layout, Running, Sender};
use heartwood_difftest::live_id::flood_source::{self, SourceBound};
use heartwood_difftest::live_id::run::ScenarioId;
use heartwood_difftest::subjects::api_v2::{CorpusFile, default_dir};
use heartwood_difftest::subjects::api_v2_served::{HarnessValues, Served};
use serde_json::json;

const CHAIN: &str = "tour";
/// The address a devnet node's API listens at (`127.P.(10+k)`, here node 1).
const NODE: [u8; 4] = [127, 0, 0, 11];

/// A real API server over a stored chain, on a loopback socket.
struct Edge {
    runtime: tokio::runtime::Runtime,
    server: Option<ServerHandle>,
    served: Arc<Served>,
}

impl Edge {
    /// The server with `limit` as its rate limit and the host's clock.
    fn start(limit: RateLimitConfig) -> Edge {
        let corpus = CorpusFile::load(&default_dir(), CHAIN).expect("the corpus file");
        let values = HarnessValues::from_meta(corpus.meta.get("harness").expect("a harness"))
            .expect("the harness values");
        let served = Arc::new(
            Served::load(&id_vectors::default_dir(), CHAIN, values).expect("the stored chain"),
        );
        let base = served.context().expect("a context");
        let mut config = base.config.clone();
        config.address = SocketAddr::from((NODE, 0));
        config.rate_limit = limit;
        let context = Arc::new(ApiContext {
            config,
            network: Arc::clone(&base.network),
            milestones: Arc::clone(&base.milestones),
            software_version: base.software_version.clone(),
            chain: Arc::clone(&base.chain),
            state: Arc::clone(&base.state),
            pool: Arc::clone(&base.pool),
            submitter: Arc::clone(&base.submitter),
            peers: Arc::clone(&base.peers),
            clock: Arc::new(heartwood_kernel::SystemClock),
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let server = server::start(context, runtime.handle()).expect("the server starts");
        Edge {
            runtime,
            server: Some(server),
            served,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.server.as_ref().expect("running").local_addr()
    }

    fn network(&self) -> String {
        self.served.network_name.clone()
    }

    /// The run's own read path, from the source address the kernel picks.
    fn http(&self) -> Http {
        Http {
            nodes: [(1, self.addr())].into(),
            timeout: Duration::from_secs(5),
        }
    }

    /// `POST body` to `route` from the loopback address `source`.
    fn post_from(&self, source: IpAddr, route: &str, body: &str) -> Reply {
        let target = self.addr();
        let stream = self.runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
            socket
                .bind(SocketAddr::new(source, 0))
                .expect("the source address is bound");
            socket.connect(target).await.expect("connected")
        });
        let mut stream = stream.into_std().expect("a blocking socket");
        stream.set_nonblocking(false).expect("blocking");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a timeout");
        let request = format!(
            "POST /api{route} HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).expect("sent");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read");
        api::parse_reply(&raw).expect("an HTTP answer")
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            self.runtime.block_on(server.stop());
        }
    }
}

/// The flood's sender as the live driver hands it to the flood, counting what it sends.
struct Counted {
    inner: SourceBound,
    sent: Arc<AtomicU64>,
    limited: Arc<AtomicU64>,
}

impl Sender for Counted {
    fn send(&self, node: u32, route: &str, body: &str) -> Answer {
        let answer = self.inner.send(node, route, body);
        self.sent.fetch_add(1, Ordering::Relaxed);
        if answer == Answer::Status(429) {
            self.limited.fetch_add(1, Ordering::Relaxed);
        }
        answer
    }
}

fn status_request(network: &str) -> String {
    api::request(network, json!({}))
}

#[test]
fn a_client_that_chooses_another_loopback_source_is_counted_apart_by_the_node() {
    let edge = Edge::start(RateLimitConfig {
        enabled: true,
        requests: 5,
        window_seconds: 60,
    });
    let body = status_request(&edge.network());
    let own = IpAddr::from([127, 0, 0, 1]);
    let alias = IpAddr::from([127, 0, 0, 200]);
    let first: Vec<u16> = (0..6)
        .map(|_| edge.post_from(own, "/network/status", &body).status)
        .collect();
    assert_eq!(first, [200, 200, 200, 200, 200, 429], "127.0.0.1 has 5");
    // The same node, another source address on the same host: its own count of 5.
    let other: Vec<u16> = (0..6)
        .map(|_| edge.post_from(alias, "/network/status", &body).status)
        .collect();
    assert_eq!(other, [200, 200, 200, 200, 200, 429], "127.0.0.200 has 5");
    // A connection that does not choose a source is the first address again.
    let plain = Sender::send(&edge.http(), 1, "/network/status", &body);
    assert_eq!(plain, Answer::Status(429));
}

#[test]
fn a_429_names_the_seconds_to_wait_and_the_wait_is_enough() {
    let edge = Edge::start(RateLimitConfig {
        enabled: true,
        requests: 2,
        window_seconds: 2,
    });
    let body = status_request(&edge.network());
    let own = IpAddr::from([127, 0, 0, 1]);
    assert_eq!(edge.post_from(own, "/network/status", &body).status, 200);
    assert_eq!(edge.post_from(own, "/network/status", &body).status, 200);
    let limited = edge.post_from(own, "/network/status", &body);
    assert_eq!(limited.status, 429);
    let seconds = serde_json::from_str::<serde_json::Value>(&limited.body)
        .expect("a JSON body")
        .pointer("/details/retry_after_seconds")
        .and_then(serde_json::Value::as_u64)
        .expect("retry_after_seconds");
    assert!((1..=2).contains(&seconds), "{seconds}");
    std::thread::sleep(Duration::from_secs(seconds));
    assert_eq!(
        edge.post_from(own, "/network/status", &body).status,
        200,
        "the wait the answer names is enough"
    );
}

/// The run's reads wait out one 429 and ask again; the generator's client does the same.
#[test]
fn a_read_and_a_generator_call_that_are_limited_wait_what_the_429_names_and_ask_once_more() {
    let edge = Edge::start(RateLimitConfig {
        enabled: true,
        requests: 2,
        window_seconds: 2,
    });
    let http = edge.http();
    let network = edge.network();
    // Two requests use up the window: the third is a 429 for a bare call, and the run's read waits.
    api::tip(&http, 1, &network).expect("the first read");
    api::tip(&http, 1, &network).expect("the second read");
    let bare = http
        .post_once(1, "/network/status", &status_request(&network), None)
        .expect("an answer");
    assert_eq!(bare.status, 429, "the window is used up");
    let started = Instant::now();
    api::tip(&http, 1, &network).expect("the read waits the seconds named and is served");
    assert!(
        started.elapsed() >= Duration::from_millis(500),
        "it waited ({:?})",
        started.elapsed()
    );
    // The same for the generator's client, whose count is the same address's.
    let seated = api::validators(&http, 1, &network);
    let generator = heartwood_txgen::api::Http {
        node: edge.addr(),
        timeout: Duration::from_secs(5),
    };
    let account = seated
        .expect("the list (waited for if need be)")
        .first()
        .expect("a validator")
        .address
        .clone();
    for _ in 0..4 {
        heartwood_txgen::api::account_state(&generator, &network, &account)
            .expect("the generator's call is served after at most one wait");
    }
}

/// The flood at the arm's rate, then the run's reads and the generator's call, from the sources
/// they use in a live run. The node limits the flood (the arm needs that to be true), and it
/// must not limit the reads and the call that are not the flood.
#[test]
fn the_flood_does_not_take_the_count_of_the_generator_and_the_reads_of_the_run() {
    let edge = Edge::start(RateLimitConfig::default());
    let http = edge.http();
    let network = edge.network();
    // What the run knows before the flood starts: the seated validators and an account.
    let rows = api::validators(&http, 1, &network).expect("the validator list");
    let account = rows.first().expect("a validator").address.clone();
    let seated: Vec<String> = rows.iter().map(|r| r.address.clone()).collect();

    // Three blocks (24 s) at 128 requests a second to the node, from four source addresses of
    // 300 requests each: the node's limit bites on the flood after about 10 s.
    let plan = FloodPlan::new(32, 4, 1, 3).expect("the arm's rate");
    let now = SystemClock.now_ms();
    let job = Job {
        plan,
        network: network.clone(),
        epoch_ms: now,
        snapshot: RoundSnapshot {
            round: 1,
            positions: (0..seated.len() as u32).collect(),
            seated: seated.clone(),
        },
        layout: Layout::of(seated.iter().map(|a| (a.clone(), 1)).collect(), false),
        accounts: seated.iter().take(20).cloned().collect(),
    };
    let (sent, limited) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let flood = Running::start(
        flood_sender(&http, &sent, &limited),
        SystemClock,
        job,
        false,
        ScenarioId(17),
        "flood-on",
    );
    // Until the node has limited the flood a good number of times (or a long wait is up).
    let started = Instant::now();
    while limited.load(Ordering::Relaxed) < 100 && started.elapsed() < Duration::from_secs(40) {
        std::thread::sleep(Duration::from_millis(50));
    }

    // The flood is still running and the node has limited it. The run's own client must be served
    // the first time it asks, with no wait: a bare request (no retry) of each kind, and the
    // generator's call timed. If the flood shared the run's count, these would be 429s (the wait
    // of the run's reads would only hide that once the flood is over).
    let mut problems = Vec::new();
    for (route, body) in [
        ("/network/status", status_request(&network)),
        (
            "/block",
            api::request(&network, json!({"block_identifier": {"index": 1}})),
        ),
    ] {
        let first = http.post_once(1, route, &body, None).expect("an answer");
        if first.status != 200 {
            problems.push(format!(
                "the run's own {route} while the flood runs: {} {}",
                first.status, first.body
            ));
        }
    }
    let asked = Instant::now();
    let generator = heartwood_txgen::api::account_state(
        &heartwood_txgen::api::Http {
            node: edge.addr(),
            timeout: Duration::from_secs(5),
        },
        &network,
        &account,
    );
    if asked.elapsed() >= Duration::from_secs(1) {
        problems.push(format!(
            "the generator's /account/details waited {:?}: it was limited",
            asked.elapsed()
        ));
    }
    let tip = api::tip(&http, 1, &network);
    let block = api::block(&http, 1, &network, 1);
    let report = flood.stop().expect("the flood report");

    assert!(
        limited.load(Ordering::Relaxed) > 0,
        "the node limits the flood ({} sent): the arm needs that",
        sent.load(Ordering::Relaxed)
    );
    assert!(report.sent() >= 1_200, "{} requests", report.sent());
    if let Err(error) = &tip {
        problems.push(format!("the read of /network/status: {error}"));
    }
    if let Err(error) = &block {
        problems.push(format!("the read of /block: {error}"));
    }
    if let Err(error) = &generator {
        problems.push(format!("the generator's /account/details: {error}"));
    }
    assert!(
        problems.is_empty(),
        "the flood ({} sent, {} limited) shares the generator's and the reads' count:\n{}",
        sent.load(Ordering::Relaxed),
        limited.load(Ordering::Relaxed),
        problems.join("\n")
    );
}

/// The sender of the flood arm, built the way the live driver builds it.
fn flood_sender(http: &Http, sent: &Arc<AtomicU64>, limited: &Arc<AtomicU64>) -> Counted {
    Counted {
        inner: SourceBound::new(http.clone(), flood_source::sources([127, 0, 0]))
            .expect("the flood's source addresses"),
        sent: Arc::clone(sent),
        limited: Arc::clone(limited),
    }
}
